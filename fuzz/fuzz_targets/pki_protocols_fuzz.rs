#![no_main]

//! PKI protocol parser fuzzing: PKCS#7, CMS, PKCS#12, OCSP, CMP, CRMF, and
//! RFC 3161 Timestamping (TS).

use arbitrary::Arbitrary;
use crown::pki::asn1::der::Reader;
use crown::pki::asn1::oid;
use crown::pki::asn1::pem;
use crown::pki::cmp::PkiMessage;
use crown::pki::cms::{
    AuthEnvelopedData, AuthenticatedData, DigestedData, EncryptedData, EnvelopedData,
    PasswordRecipientInfo, RecipientInfo,
};
use crown::pki::crmf::{CertReqMessages, CertTemplate, EncryptedValue, PbmParameter};
use crown::pki::ocsp::{BasicOcspResponse, OcspRequest, OcspResponse};
use crown::pki::pkcs12::{self, Pfx};
use crown::pki::pkcs7::{ContentInfo, Pkcs7, SignedData};
use crown::pki::ts::{
    SigningCertificate, SigningCertificateV2, TimeStampReq, TimeStampResp, TstInfo,
};
use crown::x509::cert::Certificate;
use crown::x509::pbe::{LegacyPbe, Pbes2};
use libfuzzer_sys::fuzz_target;

/// Cap KDF iterations in the fuzz harness to keep per-input execution fast
/// while all parsers still validate arbitrary iteration counts.
const FUZZ_MAX_KDF_ITERATIONS: u32 = 4096;

#[derive(Arbitrary, Debug)]
enum Action {
    Pkcs7 {
        data: Vec<u8>,
        detached: Vec<u8>,
        as_pem: bool,
    },
    CmsContentInfo {
        data: Vec<u8>,
        key: Vec<u8>,
        password: Vec<u8>,
        key_id: Vec<u8>,
    },
    CmsDirect {
        kind: u8,
        data: Vec<u8>,
        key: Vec<u8>,
        password: Vec<u8>,
        as_pem: bool,
    },
    Pkcs12 {
        data: Vec<u8>,
        password: Vec<u8>,
        as_pem: bool,
    },
    Pkcs12SafeContents {
        data: Vec<u8>,
    },
    Ocsp {
        data: Vec<u8>,
        issuer: Vec<u8>,
        nonce: Vec<u8>,
        kind: u8,
        as_pem: bool,
    },
    Cmp {
        data: Vec<u8>,
        password: Vec<u8>,
        as_pem: bool,
    },
    Crmf {
        data: Vec<u8>,
        password: Vec<u8>,
    },
    Timestamp {
        data: Vec<u8>,
        payload: Vec<u8>,
        tsa: Vec<u8>,
        kind: u8,
        as_pem: bool,
    },
}

fn pwri_is_cheap(info: &PasswordRecipientInfo) -> bool {
    let Some(kdf) = &info.key_derivation_algorithm else {
        return true;
    };
    let Some(params) = kdf.parameters.as_deref() else {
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
    (1..=FUZZ_MAX_KDF_ITERATIONS as i64).contains(&iter)
}

fn recipients_pwri_cheap(recipients: &[RecipientInfo]) -> bool {
    recipients.iter().all(|recipient| match recipient {
        RecipientInfo::Password(info) => pwri_is_cheap(info),
        _ => true,
    })
}

fn pbes2_is_cheap(alg: &crown::x509::algorithm::AlgorithmIdentifier) -> bool {
    if alg.oid.matches(oid::OID_PBES2) {
        Pbes2::parse(alg)
            .map(|p| p.iterations <= FUZZ_MAX_KDF_ITERATIONS)
            .unwrap_or(true)
    } else {
        LegacyPbe::parse(alg)
            .map(|p| p.iterations <= FUZZ_MAX_KDF_ITERATIONS)
            .unwrap_or(true)
    }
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
            if let Ok(alg) = crown::x509::algorithm::AlgorithmIdentifier::parse(&mut eci) {
                if !pbes2_is_cheap(&alg) {
                    return false;
                }
            }
        }
    }
    true
}

fn exercise_enveloped(ed: &EnvelopedData, key: &[u8], password: &[u8], key_id: &[u8]) {
    let _ = ed.encode();
    let _ = ed.to_content_info().encode();
    if recipients_pwri_cheap(&ed.recipient_infos) {
        let _ = ed.decrypt_with_password(password);
    }
    let _ = ed.decrypt_with_kek(key, key_id);
    let _ = ed.decrypt_content(key);
}

fn exercise_auth_enveloped(aed: &AuthEnvelopedData, key: &[u8], password: &[u8], key_id: &[u8]) {
    let _ = aed.encode();
    let _ = aed.to_content_info().encode();
    let _ = aed.associated_data();
    if recipients_pwri_cheap(&aed.recipient_infos) {
        let _ = aed.decrypt_with_password(password);
    }
    let _ = aed.decrypt_with_kek(key, key_id);
    let _ = aed.decrypt_content(key);
}

fn exercise_authenticated(ad: &AuthenticatedData, key: &[u8], password: &[u8], key_id: &[u8]) {
    let _ = ad.encode();
    let _ = ad.to_content_info().encode();
    let _ = ad.mac_input();
    let _ = ad.verify_mac(key);
    if recipients_pwri_cheap(&ad.recipient_infos) {
        let _ = ad.verify_with_password(password);
    }
    let _ = ad.verify_with_kek(key, key_id);
}

fn exercise_encrypted(ed: &EncryptedData, key: &[u8], password: &[u8]) {
    let _ = ed.encode();
    let _ = ed.to_content_info().encode();
    let _ = ed.decrypt_with_key(key);
    if pbes2_is_cheap(&ed.encrypted_content_info.content_encryption_algorithm) {
        let _ = ed.decrypt_with_password(password);
    }
}

fn exercise_digested(dd: &DigestedData) {
    let _ = dd.encode();
    let _ = dd.to_content_info().encode();
    let _ = dd.content();
    let _ = dd.verify();
}

fuzz_target!(|action: Action| {
    match action {
        Action::Pkcs7 {
            data,
            detached,
            as_pem,
        } => {
            let bytes = if as_pem {
                let Ok(text) = core::str::from_utf8(&data) else {
                    return;
                };
                let Ok(block) = pem::parse_first(text) else {
                    return;
                };
                block.into_data()
            } else {
                data
            };
            if let Ok(p7) = Pkcs7::parse(&bytes) {
                let _ = p7.encode();
                if let Pkcs7::SignedData(sd) = &p7 {
                    let _ = sd.encode();
                    let _ = sd.to_content_info().encode();
                    let _ = sd.verify(None);
                    let _ = sd.verify(Some(&detached));
                }
            }
            if let Ok(sd) = SignedData::parse(&bytes) {
                let _ = sd.encode();
                let _ = sd.verify(None);
                let _ = sd.verify(Some(&detached));
            }
        }
        Action::CmsContentInfo {
            data,
            key,
            password,
            key_id,
        } => {
            let password = &password[..password.len().min(64)];
            if let Ok(info) = ContentInfo::parse(&data) {
                let _ = info.encode();
                if let Ok(ed) = EnvelopedData::from_content_info(&info) {
                    exercise_enveloped(&ed, &key, password, &key_id);
                }
                if let Ok(aed) = AuthEnvelopedData::from_content_info(&info) {
                    exercise_auth_enveloped(&aed, &key, password, &key_id);
                }
                if let Ok(ad) = AuthenticatedData::from_content_info(&info) {
                    exercise_authenticated(&ad, &key, password, &key_id);
                }
                if let Ok(ed) = EncryptedData::from_content_info(&info) {
                    exercise_encrypted(&ed, &key, password);
                }
                if let Ok(dd) = DigestedData::from_content_info(&info) {
                    exercise_digested(&dd);
                }
            }
        }
        Action::CmsDirect {
            kind,
            data,
            key,
            password,
            as_pem,
        } => {
            let password = &password[..password.len().min(64)];
            let pem_text = if as_pem {
                core::str::from_utf8(&data).ok()
            } else {
                None
            };
            match kind % 5 {
                0 => {
                    let parsed = match pem_text {
                        Some(text) => EnvelopedData::from_pem(text),
                        None => EnvelopedData::parse(&data),
                    };
                    if let Ok(ed) = parsed {
                        exercise_enveloped(&ed, &key, password, b"id");
                    }
                }
                1 => {
                    let parsed = match pem_text {
                        Some(text) => AuthEnvelopedData::from_pem(text),
                        None => AuthEnvelopedData::parse(&data),
                    };
                    if let Ok(aed) = parsed {
                        exercise_auth_enveloped(&aed, &key, password, b"id");
                    }
                }
                2 => {
                    let parsed = match pem_text {
                        Some(text) => AuthenticatedData::from_pem(text),
                        None => AuthenticatedData::parse(&data),
                    };
                    if let Ok(ad) = parsed {
                        exercise_authenticated(&ad, &key, password, b"id");
                    }
                }
                3 => {
                    let parsed = match pem_text {
                        Some(text) => EncryptedData::from_pem(text),
                        None => EncryptedData::parse(&data),
                    };
                    if let Ok(ed) = parsed {
                        exercise_encrypted(&ed, &key, password);
                    }
                }
                _ => {
                    let parsed = match pem_text {
                        Some(text) => DigestedData::from_pem(text),
                        None => DigestedData::parse(&data),
                    };
                    if let Ok(dd) = parsed {
                        exercise_digested(&dd);
                    }
                }
            }
        }
        Action::Pkcs12 {
            data,
            password,
            as_pem,
        } => {
            let parsed = if as_pem {
                core::str::from_utf8(&data)
                    .ok()
                    .and_then(|text| Pfx::from_pem(text).ok())
            } else {
                Pfx::parse(&data).ok()
            };
            if let Some(pfx) = parsed {
                let _ = pfx.encode();
                let _ = pfx.to_pem();
                let _ = pfx.authenticated_safe();
                let short_pw = &password[..password.len().min(16)];
                if pfx
                    .mac
                    .as_ref()
                    .is_none_or(|m| m.iterations <= FUZZ_MAX_KDF_ITERATIONS)
                {
                    let _ = pfx.verify_mac(b"");
                    let _ = pfx.verify_mac(short_pw);
                }
                if pfx_bags_cheap(&pfx) {
                    let _ = pfx.decoded_bags(b"");
                    let _ = pfx.decoded_bags(short_pw);
                }
            }
        }
        Action::Pkcs12SafeContents { data } => {
            if let Ok(bags) = pkcs12::parse_safe_contents(&data) {
                let _ = pkcs12::encode_safe_contents(&bags);
                for bag in &bags {
                    let _ = bag.friendly_name();
                    let _ = bag.local_key_id();
                }
            }
        }
        Action::Ocsp {
            data,
            issuer,
            nonce,
            kind,
            as_pem,
        } => {
            let pem_text = if as_pem {
                core::str::from_utf8(&data).ok()
            } else {
                None
            };
            match kind % 3 {
                0 => {
                    let parsed = match pem_text {
                        Some(text) => OcspRequest::from_pem(text),
                        None => OcspRequest::parse(&data),
                    };
                    if let Ok(req) = parsed {
                        let _ = req.encode();
                        let _ = req.to_pem();
                        let _ = req.tbs_der();
                        let _ = req.nonce();
                        let _ = req.verify_signature(None);
                    }
                }
                1 => {
                    let parsed = match pem_text {
                        Some(text) => OcspResponse::from_pem(text),
                        None => OcspResponse::parse(&data),
                    };
                    if let Ok(resp) = parsed {
                        let _ = resp.encode();
                        let _ = resp.to_pem();
                        let _ = resp.basic();
                        let _ = resp.nonce();
                        let _ = resp.check_nonce(Some(&nonce));
                        if let Ok(cert) = Certificate::parse(&issuer) {
                            if cert.subject_public_key_info().key.len() <= 1024 {
                                let _ = resp.verify(&cert);
                            }
                        }
                    }
                }
                _ => {
                    if let Ok(basic) = BasicOcspResponse::parse(&data) {
                        let _ = basic.encode();
                        let _ = basic.nonce();
                    }
                }
            }
        }
        Action::Cmp {
            data,
            password,
            as_pem,
        } => {
            let parsed = if as_pem {
                core::str::from_utf8(&data)
                    .ok()
                    .and_then(|text| PkiMessage::from_pem(text).ok())
            } else {
                PkiMessage::parse(&data).ok()
            };
            if let Some(msg) = parsed {
                let _ = msg.encode();
                let _ = msg.to_pem();
                let _ = msg.protected_part();
                let _ = msg.verify_signature();
                let pbm_cheap = msg
                    .protection
                    .as_ref()
                    .and_then(|p| p.alg_id.parameters.as_deref())
                    .and_then(|der| PbmParameter::parse(der).ok())
                    .is_none_or(|p| p.iteration_count <= FUZZ_MAX_KDF_ITERATIONS);
                if pbm_cheap {
                    let _ = msg.verify_password(&password[..password.len().min(32)]);
                }
            }
        }
        Action::Crmf { data, password } => {
            if let Ok(messages) = CertReqMessages::parse(&data) {
                let _ = messages.encode();
                for msg in &messages.messages {
                    let _ = msg.encode();
                    let _ = msg.verify_popo();
                }
            }
            if let Ok(template) = CertTemplate::parse(&data) {
                let _ = template.encode();
            }
            if let Ok(ev) = EncryptedValue::parse(&data) {
                let _ = ev.encode();
            }
            if let Ok(pbm) = PbmParameter::parse(&data) {
                let _ = pbm.encode();
                if pbm.iteration_count <= FUZZ_MAX_KDF_ITERATIONS {
                    let _ = pbm.mac(&password[..password.len().min(32)], b"crmf");
                }
            }
        }
        Action::Timestamp {
            data,
            payload,
            tsa,
            kind,
            as_pem,
        } => {
            let pem_text = if as_pem {
                core::str::from_utf8(&data).ok()
            } else {
                None
            };
            match kind % 4 {
                0 => {
                    let parsed = match pem_text {
                        Some(text) => TimeStampReq::from_pem(text),
                        None => TimeStampReq::parse(&data),
                    };
                    if let Ok(req) = parsed {
                        let _ = req.encode();
                        let _ = req.to_pem();
                        let _ = req.verify_message_imprint(&payload);
                    }
                }
                1 => {
                    let parsed = match pem_text {
                        Some(text) => TimeStampResp::from_pem(text),
                        None => TimeStampResp::parse(&data),
                    };
                    if let Ok(resp) = parsed {
                        let _ = resp.encode();
                        let _ = resp.to_pem();
                        let _ = resp.basic();
                        if let Ok(cert) = Certificate::parse(&tsa) {
                            if cert.subject_public_key_info().key.len() <= 1024 {
                                let _ = resp.verify(&cert);
                            }
                        }
                    }
                }
                2 => {
                    if let Ok(info) = TstInfo::parse(&data) {
                        let _ = info.encode();
                    }
                }
                _ => {
                    if let Ok(sc) = SigningCertificate::parse(&data) {
                        let _ = sc.encode();
                    }
                    if let Ok(sc2) = SigningCertificateV2::parse(&data) {
                        let _ = sc2.encode();
                    }
                }
            }
        }
    }
});
