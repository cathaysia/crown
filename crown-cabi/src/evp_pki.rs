//! X.509 / PKCS C ABI.
//!
//! Parsing and verification for certificates, CSRs, CRLs, CMS (PKCS#7),
//! PKCS#12 containers and PKCS#8 encrypted keys. Output-producing functions
//! use the query pattern: call once with a null/too-small buffer to get the
//! required length (return value `-2`), then again with a large enough
//! buffer. `-1` is an error, `0` success, `1` true/verified, `0` false where
//! the function is a predicate.

use super::*;
use crate::math::OsRng;
use crown::pki::asn1::pem;
use crown::pki::pkcs12::{Bag, Pfx, SafeBag};
use crown::pki::pkcs7::Pkcs7 as InnerPkcs7;
use crown::x509::{
    Certificate as InnerCertificate, CertificateList, CertificationRequest, CurveId, Hash,
    PrivateKeyInfo, PublicKey, SignatureAlgorithm,
};

/// An opaque parsed X.509 certificate.
pub struct Certificate(InnerCertificate);

/// An opaque parsed PKCS#10 certification request.
pub struct Csr(CertificationRequest);

/// An opaque parsed X.509 CRL.
pub struct Crl(CertificateList);

/// An opaque parsed PKCS#7 / CMS object.
pub struct Pkcs7(InnerPkcs7);

/// An opaque parsed PKCS#12 PFX with its bags decrypted.
pub struct Pkcs12 {
    bags: Vec<SafeBag>,
    mac_verified: Option<bool>,
}

fn crypto_result(result: crown::error::CryptoResult<()>) -> i32 {
    match result {
        Ok(()) => 1,
        Err(err) => {
            let auth = matches!(err, crown::error::CryptoError::AuthenticationFailed);
            crate::set_last_crypto_error(&err);
            if auth {
                0
            } else {
                -1
            }
        }
    }
}

fn purpose_from_id(purpose: u32) -> Option<crown::x509::Purpose> {
    use crown::x509::Purpose;
    Some(match purpose {
        0 => Purpose::Any,
        1 => Purpose::SslServer,
        2 => Purpose::SslClient,
        3 => Purpose::SmimeSign,
        4 => Purpose::SmimeEncrypt,
        5 => Purpose::CodeSigning,
        6 => Purpose::OcspHelper,
        7 => Purpose::TimeStamping,
        8 => Purpose::CrlSign,
        _ => return None,
    })
}

/// `flags` bits: 1 CRL check, 2 CRL check all, 4 policy check, 8 explicit
/// policy, 16 inhibit anyPolicy, 32 x509 strict, 64 partial chain,
/// 128 inhibit policy mapping.
fn verify_flags_from_bits(flags: u32) -> crown::x509::VerifyFlags {
    crown::x509::VerifyFlags {
        crl_check: flags & 1 != 0,
        crl_check_all: flags & 2 != 0,
        policy_check: flags & 4 != 0,
        explicit_policy: flags & 8 != 0,
        inhibit_any_policy: flags & 16 != 0,
        inhibit_map: flags & 128 != 0,
        x509_strict: flags & 32 != 0,
        partial_chain: flags & 64 != 0,
    }
}

fn parse_crl_pem_or_der(data: &[u8]) -> crown::error::CryptoResult<CertificateList> {
    if let Ok(text) = core::str::from_utf8(data) {
        if text.contains("-----BEGIN") {
            return CertificateList::from_pem(text);
        }
    }
    CertificateList::parse(data)
}

fn checked_name<'a>(ptr: *const u8, len: usize) -> Result<&'a str, i32> {
    let Some(bytes) = (unsafe { slice_from_raw_parts(ptr, len) }) else {
        return Err(-1);
    };
    match core::str::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(err) => {
            crate::set_last_crypto_error(&crown::error::CryptoError::from(err));
            Err(-1)
        }
    }
}

fn parse_certificate(data: &[u8]) -> crown::error::CryptoResult<InnerCertificate> {
    if let Ok(text) = core::str::from_utf8(data) {
        if text.contains("-----BEGIN") {
            return InnerCertificate::from_pem(text);
        }
    }
    InnerCertificate::parse(data)
}

fn hash_from_id(id: u32) -> Option<Hash> {
    Some(match id {
        0 => Hash::Sha256,
        1 => Hash::Sha1,
        2 => Hash::Sha384,
        3 => Hash::Sha512,
        4 => Hash::Sha3_256,
        5 => Hash::Sm3,
        6 => Hash::Ripemd160,
        7 => Hash::Md5,
        _ => return None,
    })
}

/// Parse a certificate from PEM or DER. Returns an opaque handle, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_parse(data: *const u8, len: usize) -> *mut Certificate {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return std::ptr::null_mut();
        };
        match parse_certificate(data) {
            Ok(certificate) => Box::into_raw(Box::new(Certificate(certificate))),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Free a certificate handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_free(certificate: *mut Certificate) {
    crate::ffi_catch(move || {
        if !certificate.is_null() {
            drop(unsafe { Box::from_raw(certificate) });
        }
    })
}

/// The DER encoding of the certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_encode(
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        unsafe { write_buffer(&certificate.0.encode(), out, out_len) }
    })
}

/// The PEM encoding of the certificate (with a trailing newline).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_to_pem(
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        unsafe { write_buffer(certificate.0.to_pem().as_bytes(), out, out_len) }
    })
}

/// The subject name in RFC 4514 form.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_subject(
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let text = format!("{}", certificate.0.subject());
        unsafe { write_buffer(text.as_bytes(), out, out_len) }
    })
}

/// The issuer name in RFC 4514 form.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_issuer(
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let text = format!("{}", certificate.0.issuer());
        unsafe { write_buffer(text.as_bytes(), out, out_len) }
    })
}

/// The serial number magnitude (big-endian, without the sign octet).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_serial(
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        unsafe { write_buffer(certificate.0.serial_number(), out, out_len) }
    })
}

/// The validity window as Unix timestamps.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_validity(
    certificate: *const Certificate,
    not_before: *mut i64,
    not_after: *mut i64,
) -> i32 {
    crate::ffi_catch(move || {
        if not_before.is_null() || not_after.is_null() {
            return -1;
        }
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let validity = certificate.0.validity();
        unsafe {
            *not_before = validity.not_before.to_unix();
            *not_after = validity.not_after.to_unix();
        }
        0
    })
}

/// Fingerprint with `hash`: 0=SHA-256, 1=SHA-1, 2=SHA-384, 3=SHA-512,
/// 4=SHA3-256, 5=SM3, 6=RIPEMD-160, 7=MD5.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_fingerprint(
    certificate: *const Certificate,
    hash: u32,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let Some(hash) = hash_from_id(hash) else {
            return -1;
        };
        match certificate.0.fingerprint(hash) {
            Ok(digest) => unsafe { write_buffer(&digest, out, out_len) },
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// The DER `SubjectPublicKeyInfo` of the certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_subject_public_key_info(
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let der = certificate.0.subject_public_key_info().encode();
        unsafe { write_buffer(&der, out, out_len) }
    })
}

/// 1 when the subject equals the issuer, 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_is_self_signed(certificate: *const Certificate) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        i32::from(certificate.0.is_self_signed())
    })
}

/// 1 when the certificate has the CA basic constraint, 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_is_ca(certificate: *const Certificate) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        i32::from(certificate.0.tbs().is_ca())
    })
}

/// Verify the certificate signature with the issuer's public key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_verify_signature(
    certificate: *const Certificate,
    issuer: *const Certificate,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(certificate), Some(issuer)) =
            (unsafe { (ref_from_ptr(certificate), ref_from_ptr(issuer)) })
        else {
            return -1;
        };
        crypto_result(certificate.0.verify_signature(issuer.0.public_key()))
    })
}

/// Verify a certificate against its issuer: name chaining, CA constraints,
/// the signature and, when `check_time` is non-zero, the validity window at
/// `now` (Unix seconds; 0 means the current time is unavailable, which is
/// treated as expired).
///
/// `sm2_id` selects the SM2 identity; pass null for the GM/T default.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_verify(
    certificate: *const Certificate,
    issuer: *const Certificate,
    now: i64,
    check_time: i32,
    sm2_id: *const u8,
    sm2_id_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(certificate), Some(issuer)) =
            (unsafe { (ref_from_ptr(certificate), ref_from_ptr(issuer)) })
        else {
            return -1;
        };
        // SAFETY: `(NULL, 0)` is the default SM2 ID; a non-null pointer is an explicit ID, even when empty.
        let Ok(sm2_id) = (unsafe { optional_bytes(sm2_id, sm2_id_len) }) else {
            return -1;
        };
        let now = if check_time != 0 { Some(now) } else { None };
        let result = match sm2_id {
            None => certificate.0.verify(&issuer.0, now),
            Some(sm2_id) => certificate.0.verify_with_sm2_id(&issuer.0, now, sm2_id),
        };
        match result {
            Ok(()) => 1,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                0
            }
        }
    })
}

/// Parse a CSR from PEM or DER.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_csr_parse(data: *const u8, len: usize) -> *mut Csr {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return std::ptr::null_mut();
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => CertificationRequest::from_pem(text),
            _ => CertificationRequest::parse(data),
        };
        match parsed {
            Ok(csr) => Box::into_raw(Box::new(Csr(csr))),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Free a CSR handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_csr_free(csr: *mut Csr) {
    crate::ffi_catch(move || {
        if !csr.is_null() {
            drop(unsafe { Box::from_raw(csr) });
        }
    })
}

/// The DER encoding of the CSR.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_csr_encode(
    csr: *const Csr,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(csr) = (unsafe { ref_from_ptr(csr) }) else {
            return -1;
        };
        unsafe { write_buffer(&csr.0.encode(), out, out_len) }
    })
}

/// The subject name in RFC 4514 form.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_csr_subject(
    csr: *const Csr,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(csr) = (unsafe { ref_from_ptr(csr) }) else {
            return -1;
        };
        let text = format!("{}", csr.0.info().subject);
        unsafe { write_buffer(text.as_bytes(), out, out_len) }
    })
}

/// The DER `SubjectPublicKeyInfo` of the CSR.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_csr_public_key_info(
    csr: *const Csr,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(csr) = (unsafe { ref_from_ptr(csr) }) else {
            return -1;
        };
        let der = csr.0.info().subject_public_key_info.encode();
        unsafe { write_buffer(&der, out, out_len) }
    })
}

/// Verify the CSR self-signature. `sm2_id` may be null for the GM/T default.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_csr_verify_signature(
    csr: *const Csr,
    sm2_id: *const u8,
    sm2_id_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(csr) = (unsafe { ref_from_ptr(csr) }) else {
            return -1;
        };
        // SAFETY: `(NULL, 0)` selects the GM/T default; a non-null pointer is an explicit ID.
        let Ok(sm2_id) = (unsafe { optional_bytes(sm2_id, sm2_id_len) }) else {
            return -1;
        };
        let result = match sm2_id {
            None => csr.0.verify_signature(),
            Some(sm2_id) => csr.0.verify_signature_with_sm2_id(sm2_id),
        };
        crypto_result(result)
    })
}

/// Parse a CRL from PEM or DER.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_crl_parse(data: *const u8, len: usize) -> *mut Crl {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return std::ptr::null_mut();
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => CertificateList::from_pem(text),
            _ => CertificateList::parse(data),
        };
        match parsed {
            Ok(crl) => Box::into_raw(Box::new(Crl(crl))),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Free a CRL handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_crl_free(crl: *mut Crl) {
    crate::ffi_catch(move || {
        if !crl.is_null() {
            drop(unsafe { Box::from_raw(crl) });
        }
    })
}

/// The DER encoding of the CRL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_crl_encode(
    crl: *const Crl,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(crl) = (unsafe { ref_from_ptr(crl) }) else {
            return -1;
        };
        unsafe { write_buffer(&crl.0.encode(), out, out_len) }
    })
}

/// The issuer name in RFC 4514 form.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_crl_issuer(
    crl: *const Crl,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(crl) = (unsafe { ref_from_ptr(crl) }) else {
            return -1;
        };
        let text = format!("{}", crl.0.tbs().issuer);
        unsafe { write_buffer(text.as_bytes(), out, out_len) }
    })
}

/// Verify the CRL signature with the issuer certificate. `sm2_id` may be
/// null for the GM/T default.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_crl_verify_signature(
    crl: *const Crl,
    issuer: *const Certificate,
    sm2_id: *const u8,
    sm2_id_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(crl), Some(issuer)) = (unsafe { (ref_from_ptr(crl), ref_from_ptr(issuer)) })
        else {
            return -1;
        };
        // SAFETY: `(NULL, 0)` selects the GM/T default; a non-null pointer is an explicit ID.
        let Ok(sm2_id) = (unsafe { optional_bytes(sm2_id, sm2_id_len) }) else {
            return -1;
        };
        let result = match sm2_id {
            None => crl.0.verify_signature(issuer.0.public_key()),
            Some(sm2_id) => crl
                .0
                .verify_signature_with_sm2_id(issuer.0.public_key(), sm2_id),
        };
        crypto_result(result)
    })
}

/// 1 when `serial` (big-endian magnitude) is listed in the CRL, 0 when not.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_crl_is_revoked(
    crl: *const Crl,
    serial: *const u8,
    serial_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(crl) = (unsafe { ref_from_ptr(crl) }) else {
            return -1;
        };
        let Some(serial) = (unsafe { slice_from_raw_parts(serial, serial_len) }) else {
            return -1;
        };
        i32::from(crl.0.is_revoked(serial).is_some())
    })
}

fn parse_pkcs7(data: &[u8]) -> crown::error::CryptoResult<InnerPkcs7> {
    if let Ok(text) = core::str::from_utf8(data) {
        if text.contains("-----BEGIN") {
            let block = pem::parse_first(text)?;
            return InnerPkcs7::parse(&block.data);
        }
    }
    InnerPkcs7::parse(data)
}

/// Parse a PKCS#7 / CMS object from PEM or DER.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_parse(data: *const u8, len: usize) -> *mut Pkcs7 {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return std::ptr::null_mut();
        };
        match parse_pkcs7(data) {
            Ok(pkcs7) => Box::into_raw(Box::new(Pkcs7(pkcs7))),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Free a PKCS#7 handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_free(pkcs7: *mut Pkcs7) {
    crate::ffi_catch(move || {
        if !pkcs7.is_null() {
            drop(unsafe { Box::from_raw(pkcs7) });
        }
    })
}

/// 1 when the object is CMS SignedData, 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_is_signed_data(pkcs7: *const Pkcs7) -> i32 {
    crate::ffi_catch(move || {
        let Some(pkcs7) = (unsafe { ref_from_ptr(pkcs7) }) else {
            return -1;
        };
        i32::from(matches!(pkcs7.0, InnerPkcs7::SignedData(_)))
    })
}

/// Number of signers, or -1 when the object is not SignedData.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_signer_count(pkcs7: *const Pkcs7) -> i64 {
    crate::ffi_catch(move || {
        let Some(pkcs7) = (unsafe { ref_from_ptr(pkcs7) }) else {
            return -1;
        };
        match &pkcs7.0 {
            InnerPkcs7::SignedData(data) => data.signer_infos.len() as i64,
            _ => -1,
        }
    })
}

/// Number of embedded certificates, or -1 when not SignedData.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_certificate_count(pkcs7: *const Pkcs7) -> i64 {
    crate::ffi_catch(move || {
        let Some(pkcs7) = (unsafe { ref_from_ptr(pkcs7) }) else {
            return -1;
        };
        match &pkcs7.0 {
            InnerPkcs7::SignedData(data) => data.certificates.len() as i64,
            _ => -1,
        }
    })
}

/// Clone the embedded certificate at `index` into a new handle, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_certificate(
    pkcs7: *const Pkcs7,
    index: usize,
) -> *mut Certificate {
    crate::ffi_catch(move || {
        let Some(pkcs7) = (unsafe { ref_from_ptr(pkcs7) }) else {
            return std::ptr::null_mut();
        };
        let InnerPkcs7::SignedData(data) = &pkcs7.0 else {
            return std::ptr::null_mut();
        };
        match data.certificates.get(index) {
            Some(certificate) => Box::into_raw(Box::new(Certificate(certificate.clone()))),
            None => std::ptr::null_mut(),
        }
    })
}

/// The encapsulated content (fails for detached signatures).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_content(
    pkcs7: *const Pkcs7,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(pkcs7) = (unsafe { ref_from_ptr(pkcs7) }) else {
            return -1;
        };
        match &pkcs7.0 {
            InnerPkcs7::SignedData(data) => match data.content(None) {
                Ok(content) => unsafe { write_buffer(content, out, out_len) },
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    -1
                }
            },
            InnerPkcs7::Data(content) => unsafe { write_buffer(content, out, out_len) },
            InnerPkcs7::Other(_) | _ => -1,
        }
    })
}

/// Verify every signer. For detached signatures pass the content in
/// `detached`; pass null for attached content. `sm2_id` may be null for the
/// GM/T default. Returns 1 verified, 0 not, -1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs7_verify(
    pkcs7: *const Pkcs7,
    detached: *const u8,
    detached_len: usize,
    sm2_id: *const u8,
    sm2_id_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(pkcs7) = (unsafe { ref_from_ptr(pkcs7) }) else {
            return -1;
        };
        // SAFETY: `(NULL, 0)` means attached content / default SM2 ID.
        // A non-null pointer is explicit, including a zero-length payload or empty ID.
        let (Ok(detached), Ok(sm2_id)) = (unsafe {
            (
                optional_bytes(detached, detached_len),
                optional_bytes(sm2_id, sm2_id_len),
            )
        }) else {
            return -1;
        };
        let InnerPkcs7::SignedData(data) = &pkcs7.0 else {
            return -1;
        };
        let result = match sm2_id {
            None => data.verify(detached),
            Some(sm2_id) => data.verify_with_sm2_id(detached, sm2_id),
        };
        match result {
            Ok(()) => 1,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                0
            }
        }
    })
}

/// Parse a PKCS#12 PFX (DER or PEM) with its password. Shrouded key bags are
/// decrypted with the password; the MAC is verified when present and its
/// result is exposed through `crown_pkcs12_mac_verified`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_parse(
    data: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
) -> *mut Pkcs12 {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return std::ptr::null_mut();
        };
        let Some(password) = (unsafe { optional_slice(password, password_len) }) else {
            return std::ptr::null_mut();
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => Pfx::from_pem(text),
            _ => Pfx::parse(data),
        };
        let Ok(pfx) = parsed else {
            return std::ptr::null_mut();
        };
        let mac_verified = pfx.mac.as_ref().map(|_| pfx.verify_mac(password).is_ok());
        let Ok(bags) = pfx.decoded_bags(password) else {
            return std::ptr::null_mut();
        };
        // Decrypt every individually shrouded key bag so callers see plain keys.
        let mut decoded = Vec::with_capacity(bags.len());
        for bag in bags {
            match bag.bag {
                Bag::ShroudedKey(ref info) => {
                    match crown::x509::pbe::decrypt_private_key(info, password) {
                        Ok(key) => decoded.push(SafeBag {
                            bag: Bag::Key(key),
                            attributes: bag.attributes.clone(),
                        }),
                        Err(err) => {
                            crate::set_last_crypto_error(&err);
                            return std::ptr::null_mut();
                        }
                    }
                }
                _ => decoded.push(bag),
            }
        }
        Box::into_raw(Box::new(Pkcs12 {
            bags: decoded,
            mac_verified,
        }))
    })
}

/// Free a PKCS#12 handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_free(pkcs12: *mut Pkcs12) {
    crate::ffi_catch(move || {
        if !pkcs12.is_null() {
            drop(unsafe { Box::from_raw(pkcs12) });
        }
    })
}

/// 1 when the PFX MAC verified, 0 when there is no MAC, -1 when it did not
/// verify.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_mac_verified(pkcs12: *const Pkcs12) -> i32 {
    crate::ffi_catch(move || {
        let Some(pkcs12) = (unsafe { ref_from_ptr(pkcs12) }) else {
            return -1;
        };
        match pkcs12.mac_verified {
            Some(true) => 1,
            Some(false) => -1,
            None => 0,
        }
    })
}

/// Number of bags in the PFX.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_bag_count(pkcs12: *const Pkcs12) -> i64 {
    crate::ffi_catch(move || {
        let Some(pkcs12) = (unsafe { ref_from_ptr(pkcs12) }) else {
            return -1;
        };
        pkcs12.bags.len() as i64
    })
}

/// Kind of the bag at `index`: 0 certificate, 1 private key, 2 CRL,
/// 3 secret, 4 safeContents, 5 other; -1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_bag_kind(pkcs12: *const Pkcs12, index: usize) -> i32 {
    crate::ffi_catch(move || {
        let Some(pkcs12) = (unsafe { ref_from_ptr(pkcs12) }) else {
            return -1;
        };
        match pkcs12.bags.get(index).map(|bag| &bag.bag) {
            Some(Bag::Cert(_)) => 0,
            Some(Bag::Key(_) | Bag::ShroudedKey(_)) => 1,
            Some(Bag::Crl(_)) => 2,
            Some(Bag::Secret { .. }) => 3,
            Some(Bag::SafeContents(_)) => 4,
            Some(Bag::Other { .. } | _) => 5,
            None => -1,
        }
    })
}

/// The `friendlyName` of the bag at `index`: 1 present, 0 absent, -2 buffer too
/// small (required length written to `*out_len`), -1 error (including null
/// `out_len`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_bag_friendly_name(
    pkcs12: *const Pkcs12,
    index: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: caller guarantees `pkcs12` is null or a valid `Pkcs12` handle.
        let Some(pkcs12) = (unsafe { ref_from_ptr(pkcs12) }) else {
            return -1;
        };
        let Some(bag) = pkcs12.bags.get(index) else {
            return -1;
        };
        match bag.friendly_name() {
            Some(name) => {
                // SAFETY: caller guarantees `out_len` and `out` obey the `write_buffer` contract.
                match unsafe { write_buffer(name.as_bytes(), out, out_len) } {
                    0 => 1,
                    err => err,
                }
            }
            None => 0,
        }
    })
}

/// Clone the certificate bag at `index` into a new handle, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_bag_certificate(
    pkcs12: *const Pkcs12,
    index: usize,
) -> *mut Certificate {
    crate::ffi_catch(move || {
        let Some(pkcs12) = (unsafe { ref_from_ptr(pkcs12) }) else {
            return std::ptr::null_mut();
        };
        match pkcs12.bags.get(index).map(|bag| &bag.bag) {
            Some(Bag::Cert(certificate)) => {
                Box::into_raw(Box::new(Certificate(certificate.clone())))
            }
            _ => std::ptr::null_mut(),
        }
    })
}

/// Clone the CRL bag at `index` into a new handle, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_bag_crl(pkcs12: *const Pkcs12, index: usize) -> *mut Crl {
    crate::ffi_catch(move || {
        let Some(pkcs12) = (unsafe { ref_from_ptr(pkcs12) }) else {
            return std::ptr::null_mut();
        };
        match pkcs12.bags.get(index).map(|bag| &bag.bag) {
            Some(Bag::Crl(crl)) => Box::into_raw(Box::new(Crl(crl.clone()))),
            _ => std::ptr::null_mut(),
        }
    })
}

/// The PKCS#8 DER of the key bag at `index`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs12_bag_private_key(
    pkcs12: *const Pkcs12,
    index: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(pkcs12) = (unsafe { ref_from_ptr(pkcs12) }) else {
            return -1;
        };
        match pkcs12.bags.get(index).map(|bag| &bag.bag) {
            Some(Bag::Key(info)) => {
                let encoded = zeroize::Zeroizing::new(info.encode());
                unsafe { write_buffer(&encoded, out, out_len) }
            }
            _ => -1,
        }
    })
}

/// Decrypt a PKCS#8 `EncryptedPrivateKeyInfo` DER, writing plain PKCS#8 DER.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs8_decrypt(
    data: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return -1;
        };
        let Some(password) = (unsafe { optional_slice(password, password_len) }) else {
            return -1;
        };
        let encrypted = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => match pem::parse_first(text) {
                Ok(block) => crown::x509::EncryptedPrivateKeyInfo::parse(&block.data),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    return -1;
                }
            },
            _ => crown::x509::EncryptedPrivateKeyInfo::parse(data),
        };
        let Ok(encrypted) = encrypted else {
            return -1;
        };
        match crown::x509::pbe::decrypt_private_key(&encrypted, password) {
            Ok(info) => {
                let encoded = zeroize::Zeroizing::new(info.encode());
                unsafe { write_buffer(&encoded, out, out_len) }
            }
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Encrypt PKCS#8 DER with PBES2. `cipher`: 0=AES-128-CBC, 1=AES-192-CBC,
/// 2=AES-256-CBC, 3=3DES.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs8_encrypt(
    data: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    cipher: u32,
    iterations: u32,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        use crown::x509::pbe::{encrypt_private_key, Pbes2Cipher};
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return -1;
        };
        let Some(password) = (unsafe { optional_slice(password, password_len) }) else {
            return -1;
        };
        let cipher = match cipher {
            0 => Pbes2Cipher::Aes128Cbc { iv: Vec::new() },
            1 => Pbes2Cipher::Aes192Cbc { iv: Vec::new() },
            2 => Pbes2Cipher::Aes256Cbc { iv: Vec::new() },
            3 => Pbes2Cipher::DesEde3Cbc { iv: Vec::new() },
            _ => return -1,
        };
        let mut rng = OsRng;
        match encrypt_private_key(data, password, cipher, iterations, &mut rng) {
            Ok(encrypted) => unsafe { write_buffer(&encrypted.encode(), out, out_len) },
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// The DER `SubjectPublicKeyInfo` of a PKCS#8 key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pkcs8_public_key_info(
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return -1;
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => match pem::parse_first(text) {
                Ok(block) => PrivateKeyInfo::parse(&block.data),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    return -1;
                }
            },
            _ => PrivateKeyInfo::parse(data),
        };
        let Ok(info) = parsed else {
            return -1;
        };
        let Ok(key) = info.decode() else {
            return -1;
        };
        let Ok(public) = key.public_key() else {
            return -1;
        };
        match crown::x509::SubjectPublicKeyInfo::from_public_key(&public) {
            Ok(spki) => unsafe { write_buffer(&spki.encode(), out, out_len) },
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// A short algorithm name for a public key, for example `"rsaEncryption"`
/// for RSA, `"id-ecPublicKey"` for EC, or a dotted OID for unknown keys.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_public_key_algorithm(
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return -1;
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => match pem::parse_first(text) {
                Ok(block) => crown::x509::SubjectPublicKeyInfo::parse(&block.data),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    return -1;
                }
            },
            _ => crown::x509::SubjectPublicKeyInfo::parse(data),
        };
        let Ok(spki) = parsed else {
            return -1;
        };
        let name = match &spki.public_key {
            PublicKey::Rsa(_) => "rsaEncryption".to_string(),
            PublicKey::Ec(_) => "id-ecPublicKey".to_string(),
            PublicKey::Ed25519(_) => "Ed25519".to_string(),
            PublicKey::Ed448(_) => "Ed448".to_string(),
            PublicKey::X25519(_) => "X25519".to_string(),
            PublicKey::X448(_) => "X448".to_string(),
            PublicKey::Sm2(_) => "SM2".to_string(),
            PublicKey::Dsa(_) => "dsaEncryption".to_string(),
            PublicKey::MlDsa(key) => format!("{:?}", key.variant()),
            PublicKey::SlhDsa(key) => key.variant().name().to_string(),
            PublicKey::Unknown { algorithm, .. } => algorithm.oid.to_string(),
            _ => spki.algorithm.oid.to_string(),
        };
        unsafe { write_buffer(name.as_bytes(), out, out_len) }
    })
}

/// Number of bits of a public key, or -1 when not meaningful.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_public_key_bits(data: *const u8, len: usize) -> i64 {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return -1;
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => match pem::parse_first(text) {
                Ok(block) => crown::x509::SubjectPublicKeyInfo::parse(&block.data),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    return -1;
                }
            },
            _ => crown::x509::SubjectPublicKeyInfo::parse(data),
        };
        let Ok(spki) = parsed else {
            return -1;
        };
        match &spki.public_key {
            PublicKey::Rsa(key) => key.bit_len() as i64,
            PublicKey::Ec(key) => match key.curve() {
                CurveId::P256 => 256,
                CurveId::P384 => 384,
                CurveId::P521 => 521,
                _ => -1,
            },
            PublicKey::Sm2(_) => 256,
            PublicKey::Dsa(key) => be_bit_len(&key.params().p_bytes()) as i64,
            PublicKey::Ed25519(_) => 256,
            PublicKey::X25519(_) => 256,
            PublicKey::Ed448(_) => 456,
            PublicKey::X448(_) => 448,
            _ => -1,
        }
    })
}

fn be_bit_len(bytes: &[u8]) -> usize {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(pos) => &bytes[pos..],
        None => return 0,
    };
    trimmed.len() * 8 - trimmed[0].leading_zeros() as usize
}

/// The signature algorithm OID of a certificate as a dotted string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_signature_algorithm(
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let text = certificate.0.signature_algorithm().oid.to_string();
        unsafe { write_buffer(text.as_bytes(), out, out_len) }
    })
}

/// Whether the certificate signature algorithm is one crown can verify.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_signature_supported(
    certificate: *const Certificate,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        i32::from(SignatureAlgorithm::from_identifier(certificate.0.signature_algorithm()).is_ok())
    })
}

/// An opaque trust store for RFC 5280 path validation.
pub struct CertificateStore {
    store: crown::x509::Store,
    untrusted: Vec<InnerCertificate>,
}

/// Create an empty certificate store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_new() -> *mut CertificateStore {
    crate::ffi_catch(move || {
        Box::into_raw(Box::new(CertificateStore {
            store: crown::x509::Store::new(),
            untrusted: Vec::new(),
        }))
    })
}

/// Free a certificate store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_free(store: *mut CertificateStore) {
    crate::ffi_catch(move || {
        if !store.is_null() {
            drop(unsafe { Box::from_raw(store) });
        }
    })
}

/// Add a trust anchor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_add_trusted(
    store: *mut CertificateStore,
    certificate: *const Certificate,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(store), Some(certificate)) =
            (unsafe { (ref_from_ptr_mut(store), ref_from_ptr(certificate)) })
        else {
            return -1;
        };
        store.store.add_trusted_certificate(certificate.0.clone());
        0
    })
}

/// Add an untrusted intermediate certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_add_untrusted(
    store: *mut CertificateStore,
    certificate: *const Certificate,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(store), Some(certificate)) =
            (unsafe { (ref_from_ptr_mut(store), ref_from_ptr(certificate)) })
        else {
            return -1;
        };
        store.untrusted.push(certificate.0.clone());
        0
    })
}

/// Add a CRL (DER) to the store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_add_crl(
    store: *mut CertificateStore,
    crl: *const u8,
    crl_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: `store` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(store) = (unsafe { ref_from_ptr_mut(store) }) else {
            return -1;
        };
        let Some(data) = (unsafe { slice_from_raw_parts(crl, crl_len) }) else {
            return -1;
        };
        match crown::x509::CertificateList::parse(data) {
            Ok(parsed) => {
                store.store.add_crl(parsed);
                0
            }
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Verify `certificate` against the store.
///
/// `purpose`: 0 any, 1 sslServer, 2 sslClient, 3 smimeSign, 4 smimeEncrypt,
/// 5 codeSigning, 6 ocspHelper, 7 timeStamping, 8 crlSign.
/// `flags` bitmask: 1 CRL check, 2 CRL check all, 4 policy check,
/// 8 explicit policy, 16 inhibit anyPolicy, 32 x509 strict, 64 partial chain.
/// Returns 1 verified, 0 not, -1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_verify(
    store: *const CertificateStore,
    certificate: *const Certificate,
    now: i64,
    check_time: i32,
    purpose: u32,
    flags: u32,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(store), Some(certificate)) =
            (unsafe { (ref_from_ptr(store), ref_from_ptr(certificate)) })
        else {
            return -1;
        };
        let Some(purpose) = purpose_from_id(purpose) else {
            return crate::fail(
                crate::CROWN_ERR_INVALID_ARGUMENT,
                b"unknown certificate purpose\0",
            );
        };
        let options = crown::x509::VerifyOptions {
            time: (check_time != 0).then_some(now),
            purpose,
            flags: verify_flags_from_bits(flags),
            untrusted: store.untrusted.clone(),
            ..Default::default()
        };
        match crown::x509::verify_certificate(&store.store, &certificate.0, &options) {
            Ok(_) => 1,
            Err(err) => {
                crate::ffi_error::set_verify_error(&err);
                0
            }
        }
    })
}

/// Encrypt `content` to one RSA recipient certificate (AES-256-CBC).
/// Output is a DER `ContentInfo`; use the query pattern for `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cms_encrypt(
    content: *const u8,
    content_len: usize,
    recipient: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(content), Some(recipient)) = (unsafe {
            (
                slice_from_raw_parts(content, content_len),
                ref_from_ptr(recipient),
            )
        }) else {
            return -1;
        };
        let enveloped = match crown::pki::cms::EnvelopedDataBuilder::new(content.to_vec())
            .add_rsa_recipient(&recipient.0, crown::pki::cms::Cipher::Aes256Cbc, &mut OsRng)
            .build(&mut OsRng)
        {
            Ok(enveloped) => enveloped,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let der = enveloped.to_content_info().encode();
        unsafe { write_buffer(&der, out, out_len) }
    })
}

/// Decrypt a CMS EnvelopedData (DER) with an RSA key (PKCS#8 DER) and its
/// certificate. Returns the plaintext with the query pattern.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cms_decrypt(
    data: *const u8,
    data_len: usize,
    key: *const u8,
    key_len: usize,
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(data), Some(key), Some(certificate)) = (unsafe {
            (
                slice_from_raw_parts(data, data_len),
                slice_from_raw_parts(key, key_len),
                ref_from_ptr(certificate),
            )
        }) else {
            return -1;
        };
        let Ok(info) = PrivateKeyInfo::parse(key) else {
            return -1;
        };
        let Ok(private_key) = info.decode() else {
            return -1;
        };
        let Ok(content_info) = crown::pki::pkcs7::ContentInfo::parse(data) else {
            return -1;
        };
        let Ok(enveloped) = crown::pki::cms::EnvelopedData::from_content_info(&content_info) else {
            return -1;
        };
        match enveloped.decrypt_with_key(&private_key, &certificate.0) {
            Ok(plaintext) => {
                let plaintext = zeroize::Zeroizing::new(plaintext);
                unsafe { write_buffer(&plaintext, out, out_len) }
            }
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Decrypt a CMS EnvelopedData (DER) with a password recipient.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cms_decrypt_password(
    data: *const u8,
    data_len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(data), Some(password)) = (unsafe {
            (
                slice_from_raw_parts(data, data_len),
                optional_slice(password, password_len),
            )
        }) else {
            return -1;
        };
        let Ok(content_info) = crown::pki::pkcs7::ContentInfo::parse(data) else {
            return -1;
        };
        let Ok(enveloped) = crown::pki::cms::EnvelopedData::from_content_info(&content_info) else {
            return -1;
        };
        match enveloped.decrypt_with_password(password) {
            Ok(plaintext) => {
                let plaintext = zeroize::Zeroizing::new(plaintext);
                unsafe { write_buffer(&plaintext, out, out_len) }
            }
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Verify an OCSP response (DER or PEM) against its issuer certificate.
/// Returns 1 verified, 0 not, -1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ocsp_response_verify(
    response: *const u8,
    response_len: usize,
    issuer: *const Certificate,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(response), Some(issuer)) = (unsafe {
            (
                slice_from_raw_parts(response, response_len),
                ref_from_ptr(issuer),
            )
        }) else {
            return -1;
        };
        let parsed = match core::str::from_utf8(response) {
            Ok(text) if text.contains("-----BEGIN") => {
                crown::pki::ocsp::OcspResponse::from_pem(text)
            }
            _ => crown::pki::ocsp::OcspResponse::parse(response),
        };
        let Ok(parsed) = parsed else {
            return -1;
        };
        match parsed.verify(&issuer.0) {
            Ok(()) => 1,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                0
            }
        }
    })
}

/// An opaque parsed X.509 attribute certificate (RFC 5755).
pub struct AttributeCertificate(crown::x509::AttributeCertificate);

/// Parse an attribute certificate from PEM or DER.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_attribute_certificate_parse(
    data: *const u8,
    len: usize,
) -> *mut AttributeCertificate {
    crate::ffi_catch(move || {
        use crown::x509::AttributeCertificate as Inner;
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return std::ptr::null_mut();
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => Inner::from_pem(text),
            _ => Inner::parse(data),
        };
        match parsed {
            Ok(certificate) => Box::into_raw(Box::new(AttributeCertificate(certificate))),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Free an attribute certificate handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_attribute_certificate_free(certificate: *mut AttributeCertificate) {
    crate::ffi_catch(move || {
        if !certificate.is_null() {
            drop(unsafe { Box::from_raw(certificate) });
        }
    })
}

/// The DER encoding of the attribute certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_attribute_certificate_encode(
    certificate: *const AttributeCertificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        unsafe { write_buffer(&certificate.0.encode(), out, out_len) }
    })
}

/// The PEM encoding of the attribute certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_attribute_certificate_to_pem(
    certificate: *const AttributeCertificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        unsafe { write_buffer(certificate.0.to_pem().as_bytes(), out, out_len) }
    })
}

/// The serial number magnitude.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_attribute_certificate_serial(
    certificate: *const AttributeCertificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        unsafe { write_buffer(certificate.0.serial_number(), out, out_len) }
    })
}

/// Verify the attribute certificate against its issuer certificate,
/// optionally checking the validity window at `now`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_attribute_certificate_verify(
    certificate: *const AttributeCertificate,
    issuer: *const Certificate,
    now: i64,
    check_time: i32,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(certificate), Some(issuer)) =
            (unsafe { (ref_from_ptr(certificate), ref_from_ptr(issuer)) })
        else {
            return -1;
        };
        let now = (check_time != 0).then_some(now);
        match certificate.0.verify(&issuer.0, now) {
            Ok(()) => 1,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                0
            }
        }
    })
}

/// Whether the attribute certificate holder is the given certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_attribute_certificate_holder_matches(
    certificate: *const AttributeCertificate,
    holder: *const Certificate,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(certificate), Some(holder)) =
            (unsafe { (ref_from_ptr(certificate), ref_from_ptr(holder)) })
        else {
            return -1;
        };
        i32::from(certificate.0.holder_matches(&holder.0))
    })
}

/// Verify a CMS AuthenticatedData object with an RSA/ECDH recipient key
/// (PKCS#8 DER) and certificate; returns the content with the query pattern.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cms_authdata_verify(
    data: *const u8,
    data_len: usize,
    key: *const u8,
    key_len: usize,
    certificate: *const Certificate,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(data), Some(key), Some(certificate)) = (unsafe {
            (
                slice_from_raw_parts(data, data_len),
                slice_from_raw_parts(key, key_len),
                ref_from_ptr(certificate),
            )
        }) else {
            return -1;
        };
        let Ok(info) = PrivateKeyInfo::parse(key) else {
            return -1;
        };
        let Ok(private_key) = info.decode() else {
            return -1;
        };
        let Ok(content_info) = crown::pki::pkcs7::ContentInfo::parse(data) else {
            return -1;
        };
        let Ok(authenticated) =
            crown::pki::cms::AuthenticatedData::from_content_info(&content_info)
        else {
            return -1;
        };
        match authenticated.verify_with_key(&private_key, &certificate.0) {
            Ok(content) => unsafe { write_buffer(&content, out, out_len) },
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Verify a CMS AuthenticatedData object with a password recipient.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cms_authdata_verify_password(
    data: *const u8,
    data_len: usize,
    password: *const u8,
    password_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(data), Some(password)) = (unsafe {
            (
                slice_from_raw_parts(data, data_len),
                optional_slice(password, password_len),
            )
        }) else {
            return -1;
        };
        let Ok(content_info) = crown::pki::pkcs7::ContentInfo::parse(data) else {
            return -1;
        };
        let Ok(authenticated) =
            crown::pki::cms::AuthenticatedData::from_content_info(&content_info)
        else {
            return -1;
        };
        match authenticated.verify_with_password(password) {
            Ok(content) => unsafe { write_buffer(&content, out, out_len) },
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Verify an RFC 3161 timestamp response (DER or PEM). When `request` is
/// given, its message imprint and nonce must match. Returns 1 verified,
/// 0 not, -1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ts_verify(
    response: *const u8,
    response_len: usize,
    tsa: *const Certificate,
    request: *const u8,
    request_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(response), Some(tsa)) = (unsafe {
            (
                slice_from_raw_parts(response, response_len),
                ref_from_ptr(tsa),
            )
        }) else {
            return -1;
        };
        let Some(request) = (unsafe { optional_slice(request, request_len) }) else {
            return -1;
        };
        let parsed = match core::str::from_utf8(response) {
            Ok(text) if text.contains("-----BEGIN") => {
                crown::pki::ts::TimeStampResp::from_pem(text)
            }
            _ => crown::pki::ts::TimeStampResp::parse(response),
        };
        let Ok(parsed) = parsed else {
            return -1;
        };
        let result = if request.is_empty() {
            parsed.verify(&tsa.0)
        } else {
            match crown::pki::ts::TimeStampReq::parse(request) {
                Ok(request) => parsed.verify_request(&tsa.0, &request),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    return -1;
                }
            }
        };
        match result {
            Ok(_) => 1,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                0
            }
        }
    })
}

/// An opaque parsed CMP message (RFC 4210).
pub struct CmpMessage(crown::pki::cmp::PkiMessage);

/// Parse a CMP message from DER or PEM.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_parse(data: *const u8, len: usize) -> *mut CmpMessage {
    crate::ffi_catch(move || {
        let Some(data) = (unsafe { slice_from_raw_parts(data, len) }) else {
            return std::ptr::null_mut();
        };
        let parsed = match core::str::from_utf8(data) {
            Ok(text) if text.contains("-----BEGIN") => crown::pki::cmp::PkiMessage::from_pem(text),
            _ => crown::pki::cmp::PkiMessage::parse(data),
        };
        match parsed {
            Ok(message) => Box::into_raw(Box::new(CmpMessage(message))),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Free a CMP message handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_free(message: *mut CmpMessage) {
    crate::ffi_catch(move || {
        if !message.is_null() {
            drop(unsafe { Box::from_raw(message) });
        }
    })
}

/// The protocol version (1..=3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_pvno(message: *const CmpMessage) -> i32 {
    crate::ffi_catch(move || {
        let Some(message) = (unsafe { ref_from_ptr(message) }) else {
            return -1;
        };
        i32::from(message.0.header.pvno)
    })
}

/// The body kind: 0 ir, 1 cr, 2 p10cr, 3 kur, 4 rr, 5 ccr, 6 pkiconf,
/// 7 genm, 8 genp, 9 error, 10 certConf, 11 pollReq, 12 pollRep, 13 other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_body_kind(message: *const CmpMessage) -> i32 {
    crate::ffi_catch(move || {
        use crown::pki::cmp::PkiBody;
        let Some(message) = (unsafe { ref_from_ptr(message) }) else {
            return -1;
        };
        match &message.0.body {
            PkiBody::Ir(_) => 0,
            PkiBody::Cr(_) => 1,
            PkiBody::P10Cr(_) => 2,
            PkiBody::Kur(_) => 3,
            PkiBody::Rr(_) => 4,
            PkiBody::Ccr(_) => 5,
            PkiBody::Pkiconf => 6,
            PkiBody::Genm(_) => 7,
            PkiBody::Genp(_) => 8,
            PkiBody::Error(_) => 9,
            PkiBody::CertConf(_) => 10,
            PkiBody::PollReq(_) => 11,
            PkiBody::PollRep(_) => 12,
            PkiBody::Other { .. } | _ => 13,
        }
    })
}

fn general_name_text(name: &crown::x509::GeneralName) -> String {
    match name {
        crown::x509::GeneralName::DirectoryName(name) => name.to_string(),
        crown::x509::GeneralName::DnsName(name) => format!("DNS:{name}"),
        crown::x509::GeneralName::Rfc822Name(name) => format!("email:{name}"),
        crown::x509::GeneralName::Uri(uri) => format!("URI:{uri}"),
        other => format!("{other:?}"),
    }
}

/// The sender name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_sender(
    message: *const CmpMessage,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(message) = (unsafe { ref_from_ptr(message) }) else {
            return -1;
        };
        let text = general_name_text(&message.0.header.sender);
        unsafe { write_buffer(text.as_bytes(), out, out_len) }
    })
}

/// The recipient name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_recipient(
    message: *const CmpMessage,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(message) = (unsafe { ref_from_ptr(message) }) else {
            return -1;
        };
        let text = general_name_text(&message.0.header.recipient);
        unsafe { write_buffer(text.as_bytes(), out, out_len) }
    })
}

/// Number of embedded extra certificates.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_certificate_count(message: *const CmpMessage) -> i64 {
    crate::ffi_catch(move || {
        let Some(message) = (unsafe { ref_from_ptr(message) }) else {
            return -1;
        };
        message.0.extra_certs.len() as i64
    })
}

/// Verify the password-based protection (PBM).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_verify_password(
    message: *const CmpMessage,
    password: *const u8,
    password_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(message) = (unsafe { ref_from_ptr(message) }) else {
            return -1;
        };
        let Some(password) = (unsafe { optional_slice(password, password_len) }) else {
            return -1;
        };
        crypto_result(message.0.verify_password(password))
    })
}

/// Verify the signature-based protection against the signer in `extraCerts`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cmp_message_verify_signature(message: *const CmpMessage) -> i32 {
    crate::ffi_catch(move || {
        let Some(message) = (unsafe { ref_from_ptr(message) }) else {
            return -1;
        };
        crypto_result(message.0.verify_signature())
    })
}

/// Whether `host` matches the certificate (1 match, 0 mismatch, -1 error).
///
/// # Safety
/// `host` must be valid UTF-8 for `host_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_check_host(
    certificate: *const Certificate,
    host: *const u8,
    host_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let Ok(host) = checked_name(host, host_len) else {
            return -1;
        };
        i32::from(certificate.0.check_host(host))
    })
}

/// Whether the raw IP (`4` or `16` bytes) matches a subjectAltName iPAddress.
///
/// Returns 1 on match, 0 on mismatch, -1 on error.
///
/// # Safety
/// `ip` must be readable for `ip_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_check_ip(
    certificate: *const Certificate,
    ip: *const u8,
    ip_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let Some(ip) = (unsafe { slice_from_raw_parts(ip, ip_len) }) else {
            return -1;
        };
        if ip.len() != 4 && ip.len() != 16 {
            return crate::fail(
                crate::CROWN_ERR_INVALID_LENGTH,
                b"ip address must be 4 or 16 bytes\0",
            );
        }
        i32::from(certificate.0.check_ip(ip))
    })
}

/// Whether `email` matches the certificate (1 match, 0 mismatch, -1 error).
///
/// # Safety
/// `email` must be valid UTF-8 for `email_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_check_email(
    certificate: *const Certificate,
    email: *const u8,
    email_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(certificate) = (unsafe { ref_from_ptr(certificate) }) else {
            return -1;
        };
        let Ok(email) = checked_name(email, email_len) else {
            return -1;
        };
        i32::from(certificate.0.check_email(email))
    })
}

/// Add a CRL from PEM or DER. Returns 0 on success, -1 on error.
///
/// # Safety
/// `pem_or_der` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_add_crl_pem(
    store: *mut CertificateStore,
    pem_or_der: *const u8,
    len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(store) = (unsafe { ref_from_ptr_mut(store) }) else {
            return -1;
        };
        let Some(data) = (unsafe { slice_from_raw_parts(pem_or_der, len) }) else {
            return -1;
        };
        match parse_crl_pem_or_der(data) {
            Ok(parsed) => {
                store.store.add_crl(parsed);
                0
            }
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Path validation with depth, DNS name, inhibit-map, and a structured error code.
///
/// `has_now` non-zero uses `now_unix`. `max_depth` `0` selects the default of 100.
/// `dns_name` `NULL, 0` skips the hostname check. `flags` bit 128 is
/// `inhibit_map`. On return, `*out_verify_err_code` (when non-null) is `0` on
/// success, the positive OpenSSL `X509_V_ERR_*` code on a failed path, or `-1`
/// on a caller error.
///
/// Returns 1 verified, 0 not verified, -1 on caller error.
///
/// # Safety
/// `out_verify_err_code` and `dns_name` follow the usual pointer rules.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_certificate_store_verify_ex(
    store: *const CertificateStore,
    certificate: *const Certificate,
    now_unix: i64,
    has_now: i32,
    purpose: u32,
    flags: u32,
    max_depth: usize,
    dns_name: *const u8,
    dns_name_len: usize,
    out_verify_err_code: *mut i32,
) -> i32 {
    crate::ffi_catch(move || {
        let write_code = |code: i32| {
            if !out_verify_err_code.is_null() {
                unsafe { *out_verify_err_code = code };
            }
        };
        let (Some(store), Some(certificate)) =
            (unsafe { (ref_from_ptr(store), ref_from_ptr(certificate)) })
        else {
            write_code(-1);
            return -1;
        };
        let Some(purpose) = purpose_from_id(purpose) else {
            write_code(-1);
            return crate::fail(
                crate::CROWN_ERR_INVALID_ARGUMENT,
                b"unknown certificate purpose\0",
            );
        };
        let dns_name = match unsafe { optional_bytes(dns_name, dns_name_len) } {
            Ok(None) => None,
            Ok(Some(bytes)) => match core::str::from_utf8(bytes) {
                Ok(name) => Some(name.to_owned()),
                Err(err) => {
                    crate::set_last_crypto_error(&crown::error::CryptoError::from(err));
                    write_code(-1);
                    return -1;
                }
            },
            Err(()) => {
                write_code(-1);
                return -1;
            }
        };
        let options = crown::x509::VerifyOptions {
            time: (has_now != 0).then_some(now_unix),
            max_depth: if max_depth == 0 { 100 } else { max_depth },
            purpose,
            flags: verify_flags_from_bits(flags),
            untrusted: store.untrusted.clone(),
            dns_name,
            ..Default::default()
        };
        match crown::x509::verify_certificate(&store.store, &certificate.0, &options) {
            Ok(_) => {
                write_code(0);
                1
            }
            Err(err) => {
                let code = err.code();
                crate::ffi_error::set_verify_error(&err);
                write_code(code);
                0
            }
        }
    })
}

/// NUL-terminated crown version string matching `CARGO_PKG_VERSION`.
#[unsafe(no_mangle)]
pub extern "C" fn crown_version() -> *const std::os::raw::c_char {
    static VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
    VERSION.as_ptr().cast()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA_PEM: &[u8] = include_bytes!("../../crown/tests/data/pki/ca.pem");
    const LEAF_PEM: &[u8] = include_bytes!("../../crown/tests/data/pki/leaf.pem");
    const EC_PEM: &[u8] = include_bytes!("../../crown/tests/data/pki/ec.pem");
    const CSR: &[u8] = include_bytes!("../../crown/tests/data/pki/leaf.csr");
    const CMP_IR: &[u8] = include_bytes!("../../crown/tests/data/pki/cmp_ir_secret.der");
    const CMP_IR_SIGNED: &[u8] = include_bytes!("../../crown/tests/data/pki/cmp_ir_signed.der");

    #[test]
    fn pkcs12_bag_friendly_name_preserves_minus_one_for_null_out_len() {
        let cert = InnerCertificate::from_pem(core::str::from_utf8(CA_PEM).unwrap()).unwrap();
        let expected = "crown-test-bag";
        let p12 = Box::into_raw(Box::new(Pkcs12 {
            bags: vec![
                SafeBag {
                    bag: Bag::Cert(cert.clone()),
                    attributes: vec![crown::x509::attribute::friendly_name(expected)],
                },
                SafeBag {
                    bag: Bag::Cert(cert),
                    attributes: Vec::new(),
                },
            ],
            mac_verified: Some(true),
        }));

        unsafe {
            // Null handle or out-of-bounds index -> -1.
            let mut len = 0usize;
            assert_eq!(
                crown_pkcs12_bag_friendly_name(std::ptr::null(), 0, std::ptr::null_mut(), &mut len),
                -1
            );
            assert_eq!(
                crown_pkcs12_bag_friendly_name(p12, 99, std::ptr::null_mut(), &mut len),
                -1
            );

            // Absent friendlyName -> 0.
            assert_eq!(
                crown_pkcs12_bag_friendly_name(p12, 1, std::ptr::null_mut(), &mut len),
                0
            );

            // Present friendlyName with NULL `out_len` must return -1 (NOT -2).
            assert_eq!(
                crown_pkcs12_bag_friendly_name(p12, 0, std::ptr::null_mut(), std::ptr::null_mut()),
                -1
            );

            // Query with NULL `out` returns -2 and writes required length.
            assert_eq!(
                crown_pkcs12_bag_friendly_name(p12, 0, std::ptr::null_mut(), &mut len),
                -2
            );
            assert_eq!(len, expected.len());

            // Undersized buffer returns -2, writes required length, leaves buffer untouched.
            let mut small = vec![0xAAu8; expected.len() - 1];
            let mut cap = small.len();
            assert_eq!(
                crown_pkcs12_bag_friendly_name(p12, 0, small.as_mut_ptr(), &mut cap),
                -2
            );
            assert_eq!(cap, expected.len());
            assert!(small.iter().all(|&b| b == 0xAA));

            // Sufficient buffer returns 1 and writes exact bytes.
            let mut buf = vec![0u8; expected.len()];
            assert_eq!(
                crown_pkcs12_bag_friendly_name(p12, 0, buf.as_mut_ptr(), &mut cap),
                1
            );
            assert_eq!(cap, expected.len());
            assert_eq!(buf.as_slice(), expected.as_bytes());

            crown_pkcs12_free(p12);
        }
    }

    #[test]
    fn verify_signature_and_cmp_return_codes_preserved() {
        unsafe {
            let ca = crown_certificate_parse(CA_PEM.as_ptr(), CA_PEM.len());
            let leaf = crown_certificate_parse(LEAF_PEM.as_ptr(), LEAF_PEM.len());
            let ec = crown_certificate_parse(EC_PEM.as_ptr(), EC_PEM.len());
            assert!(!ca.is_null());
            assert!(!leaf.is_null());
            assert!(!ec.is_null());

            assert_eq!(crown_certificate_verify_signature(ca, ca), 1);
            assert_eq!(crown_certificate_verify_signature(leaf, ca), 1);
            assert_eq!(crown_certificate_verify_signature(leaf, leaf), 0);
            // Mismatched key type (RSA signature verified with EC key) takes
            // `crypto_result`'s non-auth `-1` branch.
            assert_eq!(crown_certificate_verify_signature(leaf, ec), -1);
            assert_eq!(crown_certificate_verify_signature(std::ptr::null(), ca), -1);

            crown_certificate_free(ca);
            crown_certificate_free(leaf);
            crown_certificate_free(ec);

            let csr = crown_csr_parse(CSR.as_ptr(), CSR.len());
            assert!(!csr.is_null());
            assert_eq!(crown_csr_verify_signature(csr, std::ptr::null(), 0), 1);
            assert_eq!(
                crown_csr_verify_signature(std::ptr::null(), std::ptr::null(), 0),
                -1
            );
            crown_csr_free(csr);

            let mut tampered_csr_der = pem::parse_first(core::str::from_utf8(CSR).unwrap())
                .unwrap()
                .into_data();
            let last = tampered_csr_der.len() - 1;
            tampered_csr_der[last] ^= 0x01;
            let tampered_csr = crown_csr_parse(tampered_csr_der.as_ptr(), tampered_csr_der.len());
            assert!(!tampered_csr.is_null());
            assert_eq!(
                crown_csr_verify_signature(tampered_csr, std::ptr::null(), 0),
                0
            );
            crown_csr_free(tampered_csr);

            let cmp = crown_cmp_message_parse(CMP_IR.as_ptr(), CMP_IR.len());
            assert!(!cmp.is_null());
            assert_eq!(
                crown_cmp_message_verify_password(cmp, b"test".as_ptr(), 4),
                1
            );
            assert_eq!(
                crown_cmp_message_verify_password(cmp, b"wrong".as_ptr(), 5),
                0
            );
            assert_eq!(crown_cmp_message_verify_signature(cmp), 0);
            crown_cmp_message_free(cmp);

            let cmp_signed = crown_cmp_message_parse(CMP_IR_SIGNED.as_ptr(), CMP_IR_SIGNED.len());
            assert!(!cmp_signed.is_null());
            assert_eq!(crown_cmp_message_verify_signature(cmp_signed), 1);
            assert_eq!(
                crown_cmp_message_verify_password(cmp_signed, b"test".as_ptr(), 4),
                0
            );
            assert_eq!(crown_cmp_message_verify_signature(std::ptr::null()), -1);
            crown_cmp_message_free(cmp_signed);

            let mut tampered_msg = crown::pki::cmp::PkiMessage::parse(CMP_IR_SIGNED).unwrap();
            let sig = &mut tampered_msg.protection.as_mut().unwrap().value;
            let last = sig.len() - 1;
            sig[last] ^= 0x01;
            let tampered_cmp_der = tampered_msg.encode();
            let tampered_cmp =
                crown_cmp_message_parse(tampered_cmp_der.as_ptr(), tampered_cmp_der.len());
            assert!(!tampered_cmp.is_null());
            assert_eq!(crown_cmp_message_verify_signature(tampered_cmp), 0);
            crown_cmp_message_free(tampered_cmp);
        }
    }
}

#[cfg(test)]
mod hygiene_tests {
    use super::*;

    #[test]
    fn version_string_is_nul_terminated() {
        let version = unsafe { std::ffi::CStr::from_ptr(crown_version()) };
        assert_eq!(version.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
    }
}

#[cfg(test)]
mod name_and_verify_ex_tests {
    use super::*;

    const SAN_PEM: &[u8] = include_bytes!("../../crown/tests/data/pki/matching_san.pem");
    const CRL_PEM: &[u8] = include_bytes!("../../crown/tests/data/pki/crl.pem");
    const CA_PEM: &[u8] = include_bytes!("../../crown/tests/data/pki/ca.pem");
    const LEAF_PEM: &[u8] = include_bytes!("../../crown/tests/data/pki/leaf.pem");

    #[test]
    fn certificate_name_checks_crl_pem_and_verify_ex() {
        unsafe {
            assert_eq!(
                crown_certificate_check_host(std::ptr::null(), b"a".as_ptr(), 1),
                -1
            );
            let cert = crown_certificate_parse(SAN_PEM.as_ptr(), SAN_PEM.len());
            assert!(!cert.is_null());
            let host = b"www.crown.example";
            assert_eq!(
                crown_certificate_check_host(cert, host.as_ptr(), host.len()),
                1
            );
            let bad = b"no.crown.example";
            assert_eq!(
                crown_certificate_check_host(cert, bad.as_ptr(), bad.len()),
                0
            );
            let email = b"user@crown.example";
            assert_eq!(
                crown_certificate_check_email(cert, email.as_ptr(), email.len()),
                1
            );
            assert_eq!(
                crown_certificate_check_email(cert, b"nope@crown.example".as_ptr(), 17),
                0
            );
            let ip = [127u8, 0, 0, 1];
            assert_eq!(crown_certificate_check_ip(cert, ip.as_ptr(), ip.len()), 1);
            let v6 = [0u8; 16];
            let mut v6 = v6;
            v6[15] = 1;
            assert_eq!(crown_certificate_check_ip(cert, v6.as_ptr(), v6.len()), 1);
            assert_eq!(crown_certificate_check_ip(cert, ip.as_ptr(), 3), -1);
            let bad_utf = [0xffu8];
            assert_eq!(crown_certificate_check_host(cert, bad_utf.as_ptr(), 1), -1);
            crown_certificate_free(cert);

            let store = crown_certificate_store_new();
            assert!(!store.is_null());
            assert_eq!(
                crown_certificate_store_add_crl_pem(store, CRL_PEM.as_ptr(), CRL_PEM.len()),
                0
            );
            assert_eq!(
                crown_certificate_store_add_crl_pem(store, b"not a crl".as_ptr(), 9),
                -1
            );
            let ca = crown_certificate_parse(CA_PEM.as_ptr(), CA_PEM.len());
            let leaf = crown_certificate_parse(LEAF_PEM.as_ptr(), LEAF_PEM.len());
            assert_eq!(crown_certificate_store_add_trusted(store, ca), 0);
            let dns = b"leaf.crown.example";
            let mut err = 99i32;
            assert_eq!(
                crown_certificate_store_verify_ex(
                    store,
                    leaf,
                    0,
                    0,
                    0,
                    0,
                    0,
                    dns.as_ptr(),
                    dns.len(),
                    &mut err,
                ),
                1
            );
            assert_eq!(err, 0);
            let wrong = b"other.example";
            assert_eq!(
                crown_certificate_store_verify_ex(
                    store,
                    leaf,
                    0,
                    0,
                    0,
                    128,
                    5,
                    wrong.as_ptr(),
                    wrong.len(),
                    &mut err,
                ),
                0
            );
            assert_ne!(err, 0);
            assert_eq!(crown_last_error_code(), err);
            crown_certificate_free(ca);
            crown_certificate_free(leaf);
            crown_certificate_store_free(store);
        }
    }
}
