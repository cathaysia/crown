//! `crown::x509`-backed `ServerCertVerifier` and `ClientCertVerifier` implementations.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

use crown::ecdsa::{CurveId, DigestId};
use crown::error::CryptoError;
use crown::ml_dsa::MlDsaVariant;
use crown::pki::asn1::oid;
use crown::pki::ocsp::{
    BasicOcspResponse, CertStatus, OcspResponse, OcspResponseStatus, OID_ID_PKIX_OCSP_BASIC,
};
use crown::x509::algorithm::{AlgorithmIdentifier, Hash, SignatureAlgorithm};
use crown::x509::extensions::{GeneralName, KeyUsage};
use crown::x509::keys::PublicKey;
use crown::x509::verify::{
    verify_certificate, Purpose, Store, VerifyError, VerifyFlags, VerifyOptions,
};
use crown::x509::Certificate;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertRevocationListError, CertificateError, DigitallySignedStruct, DistinguishedName, Error,
    OtherError, PeerMisbehaved, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, IpAddr, ServerName, UnixTime};

use crate::verify_alg::{
    rsa_public_key_within_dos_caps, validate_rsa_public_key, verify_ecdsa, verify_ed25519,
    verify_ml_dsa, verify_rsa_pkcs1, verify_rsa_pss, RsaHash, SUPPORTED_SIG_ALGS,
};

/// A rustls [`ServerCertVerifier`] backed by [`crown::x509::verify`].
///
/// Validates server certificate chains against a [`Store`] with
/// [`Purpose::SslServer`], enforces RFC 6125 / WebPKI SAN identity matching
/// (strict DNS SANs without CN fallback, leftmost single-label `*` wildcards,
/// and exact IPv4/IPv6 IP SANs), and verifies TLS 1.2 / 1.3 handshake
/// signatures using `crown`.
#[derive(Clone)]
pub struct CrownServerCertVerifier {
    store: Arc<Store>,
    flags: VerifyFlags,
    root_hint_subjects: Option<Vec<DistinguishedName>>,
}

impl CrownServerCertVerifier {
    /// Create a server certificate verifier backed by the operating system's
    /// certificate store or platform verifier ([`Store::system`]).
    #[cfg(feature = "platform-cert")]
    #[cfg_attr(docsrs, doc(cfg(feature = "platform-cert")))]
    pub fn system() -> Result<Self, Error> {
        let store = Store::system().map_err(|err| {
            Error::General(alloc::format!(
                "failed to load system root certificates: {err}"
            ))
        })?;
        Ok(Self::new(store))
    }

    /// Create a server certificate verifier backed by [`Store::system`] plus
    /// additional custom trust anchors (for example, private enterprise or
    /// post-quantum ML-DSA CAs).
    #[cfg(feature = "platform-cert")]
    #[cfg_attr(docsrs, doc(cfg(feature = "platform-cert")))]
    pub fn system_with_extra_roots(
        extra_roots: impl IntoIterator<Item = Certificate>,
    ) -> Result<Self, Error> {
        let mut store = Store::system().map_err(|err| {
            Error::General(alloc::format!(
                "failed to load system root certificates: {err}"
            ))
        })?;
        for cert in extra_roots {
            store.add_trusted_certificate(cert);
        }
        Ok(Self::new(store))
    }

    /// Create a server certificate verifier using the trust anchors (and any
    /// CRLs) in `store`.
    ///
    /// When `store` contains one or more CRLs, leaf revocation checking
    /// (`VerifyFlags::crl_check`) is enabled automatically.
    #[must_use]
    pub fn new(store: impl Into<Arc<Store>>) -> Self {
        let store = store.into();
        let flags = VerifyFlags {
            crl_check: !store.crls().is_empty(),
            ..VerifyFlags::default()
        };
        Self {
            store,
            flags,
            root_hint_subjects: None,
        }
    }

    /// Override the [`VerifyFlags`] passed to [`verify_certificate`].
    #[must_use]
    pub fn with_flags(mut self, flags: VerifyFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Advertise trusted CA subjects in the TLS 1.3 `certificate_authorities`
    /// ClientHello extension.
    #[must_use]
    pub fn with_root_hint_subjects(mut self, subjects: Vec<DistinguishedName>) -> Self {
        self.root_hint_subjects = Some(subjects);
        self
    }

    /// Borrow the underlying [`Store`].
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }
}

impl Debug for CrownServerCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("CrownServerCertVerifier");
        #[cfg(feature = "platform-cert")]
        s.field("system_pool", &self.store.is_system_pool());
        s.field("trusted_roots", &self.store.trusted_certificates().len())
            .field("crls", &self.store.crls().len())
            .field("flags", &self.flags)
            .finish()
    }
}

impl ServerCertVerifier for CrownServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let leaf = parse_cert(end_entity)?;
        let untrusted = parse_intermediates(intermediates)?;
        let now_secs = unix_time_to_i64(now)?;

        // Reject a weak leaf and DoS-sized RSA keys before chain verification
        // so oversized moduli cannot trigger expensive modular exponentiation.
        // Weak unused intermediates are not rejected here.
        check_pre_verify_policy(&leaf, &untrusted)?;
        reject_weak_crls(&self.store)?;

        let options = VerifyOptions {
            time: Some(now_secs),
            purpose: Purpose::SslServer,
            flags: self.flags,
            untrusted,
            ..VerifyOptions::default()
        };

        let verified =
            verify_certificate(&self.store, &leaf, &options).map_err(map_verify_error)?;
        check_chain_key_policy(verified.chain())?;
        verify_server_identity(&leaf, server_name)?;

        if !ocsp_response.is_empty() {
            let issuer = verified.chain().get(1).unwrap_or_else(|| verified.leaf());
            verify_stapled_ocsp(&leaf, issuer, ocsp_response, now_secs)?;
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.root_hint_subjects.as_deref()
    }
}

/// A rustls [`ClientCertVerifier`] backed by [`crown::x509::verify`].
///
/// Supports both mandatory client authentication ([`Self::new`]) and optional
/// client authentication ([`Self::allow_unauthenticated`]).
#[derive(Clone)]
pub struct CrownClientCertVerifier {
    store: Arc<Store>,
    flags: VerifyFlags,
    mandatory: bool,
    root_hint_subjects: Vec<DistinguishedName>,
}

impl CrownClientCertVerifier {
    /// Create a client certificate verifier that requires every connecting
    /// client to present a valid certificate chaining to `store`.
    #[must_use]
    pub fn new(store: impl Into<Arc<Store>>) -> Self {
        Self::build(store.into(), true)
    }

    /// Create a client certificate verifier that requests client certificates
    /// but allows clients to connect without presenting one.
    #[must_use]
    pub fn allow_unauthenticated(store: impl Into<Arc<Store>>) -> Self {
        Self::build(store.into(), false)
    }

    fn build(store: Arc<Store>, mandatory: bool) -> Self {
        let flags = VerifyFlags {
            crl_check: !store.crls().is_empty(),
            ..VerifyFlags::default()
        };
        let root_hint_subjects = store
            .trusted_certificates()
            .iter()
            .map(|cert| DistinguishedName::from(cert.subject().encode()))
            .collect();
        Self {
            store,
            flags,
            mandatory,
            root_hint_subjects,
        }
    }

    /// Override the [`VerifyFlags`] passed to [`verify_certificate`].
    #[must_use]
    pub fn with_flags(mut self, flags: VerifyFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Override the CA distinguished names hinted to clients in
    /// `CertificateRequest`.
    #[must_use]
    pub fn with_root_hint_subjects(mut self, subjects: Vec<DistinguishedName>) -> Self {
        self.root_hint_subjects = subjects;
        self
    }

    /// Borrow the underlying [`Store`].
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }
}

impl Debug for CrownClientCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("CrownClientCertVerifier");
        #[cfg(feature = "platform-cert")]
        s.field("system_pool", &self.store.is_system_pool());
        s.field("trusted_roots", &self.store.trusted_certificates().len())
            .field("crls", &self.store.crls().len())
            .field("mandatory", &self.mandatory)
            .field("flags", &self.flags)
            .finish()
    }
}

impl ClientCertVerifier for CrownClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.root_hint_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let leaf = parse_cert(end_entity)?;
        let untrusted = parse_intermediates(intermediates)?;
        let now_secs = unix_time_to_i64(now)?;

        // Reject a weak leaf and DoS-sized RSA keys before chain verification
        // so oversized moduli cannot trigger expensive modular exponentiation.
        // Weak unused intermediates are not rejected here.
        check_pre_verify_policy(&leaf, &untrusted)?;
        reject_weak_crls(&self.store)?;

        let options = VerifyOptions {
            time: Some(now_secs),
            purpose: Purpose::SslClient,
            flags: self.flags,
            untrusted,
            ..VerifyOptions::default()
        };

        let verified =
            verify_certificate(&self.store, &leaf, &options).map_err(map_verify_error)?;
        check_chain_key_policy(verified.chain())?;

        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }
}

fn parse_cert(der: &CertificateDer<'_>) -> Result<Certificate, Error> {
    if der.as_ref().is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    Certificate::parse(der.as_ref())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))
}

/// Cap peer-supplied intermediates before chain building (DoS).
const MAX_INTERMEDIATES: usize = 64;

fn parse_intermediates(intermediates: &[CertificateDer<'_>]) -> Result<Vec<Certificate>, Error> {
    if intermediates.len() > MAX_INTERMEDIATES {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    intermediates.iter().map(parse_cert).collect()
}

fn unix_time_to_i64(now: UnixTime) -> Result<i64, Error> {
    i64::try_from(now.as_secs()).map_err(|_| Error::InvalidCertificate(CertificateError::Expired))
}

fn is_weak_hash(hash: Hash) -> bool {
    let hash_oid = hash.oid();
    hash_oid == oid::OID_SHA1
        || hash_oid == oid::OID_MD2
        || hash_oid == oid::OID_MD4
        || hash_oid == oid::OID_MD5
        || hash_oid == oid::OID_RIPEMD160
}

fn is_weak_signature_algorithm(alg: &AlgorithmIdentifier) -> bool {
    const WEAK_OIDS: &[&[u64]] = &[
        oid::OID_MD2_WITH_RSA,
        oid::OID_MD4_WITH_RSA,
        oid::OID_MD5_WITH_RSA,
        oid::OID_SHA1_WITH_RSA,
        oid::OID_RIPEMD160_WITH_RSA,
        oid::OID_ECDSA_WITH_SHA1,
        oid::OID_DSA_WITH_SHA1,
    ];
    if WEAK_OIDS.iter().any(|weak| alg.oid.matches(weak)) {
        return true;
    }
    if let Ok(sig_alg) = SignatureAlgorithm::from_identifier(alg) {
        if let Some(hash) = sig_alg.hash() {
            if is_weak_hash(hash) {
                return true;
            }
        }
    }
    false
}

fn check_cert_rsa_key_policy(cert: &Certificate) -> Result<(), Error> {
    if let PublicKey::Rsa(rsa) = cert.public_key() {
        if !validate_rsa_public_key(rsa) {
            return Err(Error::InvalidCertificate(CertificateError::BadSignature));
        }
    }
    Ok(())
}

/// Pre-verification key-policy check.
///
/// The leaf is held to the full RSA policy (including the 2048-bit minimum).
/// Untrusted intermediates are only rejected for DoS caps (modulus above 8192
/// bits or a huge exponent). A weak key on an *unused* intermediate must not
/// fail the handshake; the verified chain is checked by
/// [`check_chain_key_policy`].
fn check_pre_verify_policy(leaf: &Certificate, untrusted: &[Certificate]) -> Result<(), Error> {
    check_cert_rsa_key_policy(leaf)?;
    for cert in untrusted {
        if let PublicKey::Rsa(rsa) = cert.public_key() {
            if !rsa_public_key_within_dos_caps(rsa) {
                return Err(Error::InvalidCertificate(CertificateError::BadSignature));
            }
        }
    }
    Ok(())
}

fn reject_weak_crls(store: &Store) -> Result<(), Error> {
    for crl in store.crls() {
        if is_weak_signature_algorithm(crl.signature_algorithm())
            || is_weak_signature_algorithm(&crl.tbs().signature)
        {
            return Err(Error::InvalidCertRevocationList(
                CertRevocationListError::BadSignature,
            ));
        }
    }
    Ok(())
}

fn check_chain_key_policy(chain: &[Certificate]) -> Result<(), Error> {
    let anchor_index = chain.len().saturating_sub(1);
    for (index, cert) in chain.iter().enumerate() {
        check_cert_rsa_key_policy(cert)?;
        // Check signature algorithms on all non-anchor certificates in the
        // chain (and on single-certificate inputs such as delegated OCSP
        // responders when not self-signed). Self-signed trust anchors are
        // trusted by identity, not by their self-signature.
        let is_self_signed_anchor = index == anchor_index && cert.is_self_signed();
        if !is_self_signed_anchor
            && (is_weak_signature_algorithm(cert.signature_algorithm())
                || is_weak_signature_algorithm(&cert.tbs().signature))
        {
            return Err(Error::InvalidCertificate(CertificateError::BadSignature));
        }
    }
    Ok(())
}

#[cfg(feature = "std")]
#[derive(Debug)]
struct OcspVerificationError(&'static str);

#[cfg(feature = "std")]
impl fmt::Display for OcspVerificationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for OcspVerificationError {}

fn ocsp_other_error(msg: &'static str) -> OtherError {
    #[cfg(feature = "std")]
    {
        OtherError(Arc::new(OcspVerificationError(msg)))
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = msg;
        OtherError()
    }
}

fn same_certificate(a: &Certificate, b: &Certificate) -> bool {
    (a.subject() == b.subject()
        && a.subject_public_key_info().key == b.subject_public_key_info().key)
        || a.encode() == b.encode()
}

/// Verify a stapled DER `OCSPResponse` (RFC 6960) against `leaf` and its
/// verified `issuer` at validation time `now_secs`.
fn verify_stapled_ocsp(
    leaf: &Certificate,
    issuer: &Certificate,
    ocsp_response: &[u8],
    now_secs: i64,
) -> Result<(), Error> {
    let response = OcspResponse::parse(ocsp_response)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if response.status != OcspResponseStatus::Successful {
        return Err(Error::InvalidCertificate(
            CertificateError::InvalidOcspResponse,
        ));
    }

    let response_bytes = response
        .response_bytes
        .as_ref()
        .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if !response_bytes.response_type.matches(OID_ID_PKIX_OCSP_BASIC) {
        return Err(Error::InvalidCertificate(
            CertificateError::InvalidOcspResponse,
        ));
    }
    let basic = BasicOcspResponse::parse(&response_bytes.response)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if is_weak_signature_algorithm(&basic.signature_algorithm) {
        return Err(Error::InvalidCertificate(CertificateError::BadSignature));
    }
    // Reject a producedAt that is unreasonably far in the future (5 min skew).
    const OCSP_MAX_FUTURE_SKEW_SECS: i64 = 300;
    if basic.tbs_response_data.produced_at.to_unix()
        > now_secs.saturating_add(OCSP_MAX_FUTURE_SKEW_SECS)
    {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }

    let responder = basic
        .find_responder(issuer)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))?;

    if !same_certificate(responder, issuer) {
        check_chain_key_policy(core::slice::from_ref(responder))?;
        let validity = responder.validity();
        if now_secs < validity.not_before.to_unix() {
            return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now_secs > validity.not_after.to_unix() {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }
    }

    basic
        .verify_with_responder(issuer, Some(responder))
        .map_err(|err| map_ocsp_verify_error(err, responder, &basic))?;

    let mut matched = false;
    for single in &basic.tbs_response_data.responses {
        if !single.matches(leaf, issuer).unwrap_or(false) {
            continue;
        }
        matched = true;

        if single.this_update.to_unix() > now_secs {
            return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if let Some(next_update) = single.next_update {
            if now_secs > next_update.to_unix() {
                return Err(Error::InvalidCertificate(CertificateError::Expired));
            }
        }

        match single.cert_status {
            CertStatus::Good => {}
            CertStatus::Revoked { .. } => {
                return Err(Error::InvalidCertificate(CertificateError::Revoked));
            }
            CertStatus::Unknown | _ => {
                return Err(Error::InvalidCertificate(
                    CertificateError::UnknownRevocationStatus,
                ));
            }
        }
    }

    if !matched {
        return Err(Error::InvalidCertificate(CertificateError::Other(
            ocsp_other_error("ocsp response does not match server certificate"),
        )));
    }

    Ok(())
}

fn map_ocsp_verify_error(
    err: CryptoError,
    responder: &Certificate,
    basic: &BasicOcspResponse,
) -> Error {
    match err {
        CryptoError::AuthenticationFailed => {
            Error::InvalidCertificate(CertificateError::BadSignature)
        }
        CryptoError::PkiError(msg)
            if msg.contains("OCSP signing") || msg.contains("extended key usage") =>
        {
            Error::InvalidCertificate(CertificateError::InvalidPurpose)
        }
        CryptoError::PkiError(msg) if msg.contains("expired or not yet valid") => {
            let produced = basic.tbs_response_data.produced_at.to_unix();
            if produced < responder.validity().not_before.to_unix() {
                Error::InvalidCertificate(CertificateError::NotValidYet)
            } else {
                Error::InvalidCertificate(CertificateError::Expired)
            }
        }
        _ => Error::InvalidCertificate(CertificateError::BadSignature),
    }
}

fn map_verify_error(err: VerifyError) -> Error {
    match err {
        VerifyError::CertificateExpired => Error::InvalidCertificate(CertificateError::Expired),
        VerifyError::CertificateNotYetValid => {
            Error::InvalidCertificate(CertificateError::NotValidYet)
        }
        VerifyError::CertificateRevoked => Error::InvalidCertificate(CertificateError::Revoked),
        VerifyError::UnableToGetIssuerCertificate
        | VerifyError::UnableToGetIssuerCertificateLocally
        | VerifyError::DepthZeroSelfSignedCertificate
        | VerifyError::SelfSignedCertificateInChain
        | VerifyError::CertificateUntrusted
        | VerifyError::AuthorityKeyIdentifierMismatch => {
            Error::InvalidCertificate(CertificateError::UnknownIssuer)
        }
        VerifyError::CertificateSignatureFailure => {
            Error::InvalidCertificate(CertificateError::BadSignature)
        }
        VerifyError::InvalidPurpose
        | VerifyError::KeyUsageNoCertSign
        | VerifyError::InvalidCa
        | VerifyError::InvalidNonCa
        | VerifyError::PathLengthExceeded => {
            Error::InvalidCertificate(CertificateError::InvalidPurpose)
        }
        VerifyError::UnhandledCriticalExtension => {
            Error::InvalidCertificate(CertificateError::UnhandledCriticalExtension)
        }
        VerifyError::UnableToGetCrl
        | VerifyError::CrlNotYetValid
        | VerifyError::DifferentCrlScope => {
            Error::InvalidCertificate(CertificateError::UnknownRevocationStatus)
        }
        VerifyError::CrlExpired => {
            Error::InvalidCertificate(CertificateError::ExpiredRevocationList)
        }
        VerifyError::CrlSignatureFailure => {
            Error::InvalidCertRevocationList(CertRevocationListError::BadSignature)
        }
        VerifyError::KeyUsageNoCrlSign => {
            Error::InvalidCertRevocationList(CertRevocationListError::IssuerInvalidForCrl)
        }
        VerifyError::UnhandledCriticalCrlExtension => {
            Error::InvalidCertRevocationList(CertRevocationListError::UnsupportedCriticalExtension)
        }
        VerifyError::PermittedViolation
        | VerifyError::ExcludedViolation
        | VerifyError::UnsupportedConstraintDistance
        | VerifyError::UnsupportedConstraintType
        | VerifyError::UnsupportedNameSyntax
        | VerifyError::HostnameMismatch => {
            Error::InvalidCertificate(CertificateError::NotValidForName)
        }
        VerifyError::InvalidPolicyExtension | VerifyError::NoExplicitPolicy => {
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        }
        VerifyError::Other(CryptoError::AuthenticationFailed) => {
            Error::InvalidCertificate(CertificateError::BadSignature)
        }
        VerifyError::Other(CryptoError::UnsupportedOperation(_)) => {
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        }
        VerifyError::Other(_) | _ => Error::InvalidCertificate(CertificateError::BadEncoding),
    }
}

/// Strict RFC 6125 / WebPKI server identity matching (no CN fallback).
fn verify_server_identity(leaf: &Certificate, server_name: &ServerName<'_>) -> Result<(), Error> {
    let Some(san_entries) = leaf.tbs().subject_alt_names() else {
        return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
    };

    let matched = match server_name {
        ServerName::DnsName(dns) => san_entries.iter().any(|entry| match entry {
            GeneralName::DnsName(pattern) => dns_san_matches(pattern, dns.as_ref()),
            _ => false,
        }),
        ServerName::IpAddress(ip) => {
            let expected: &[u8] = match ip {
                IpAddr::V4(v4) => v4.as_ref(),
                IpAddr::V6(v6) => v6.as_ref(),
            };
            san_entries.iter().any(|entry| match entry {
                GeneralName::IpAddress(raw) => raw.as_slice() == expected,
                _ => false,
            })
        }
        _ => false,
    };

    if matched {
        Ok(())
    } else {
        Err(Error::InvalidCertificate(CertificateError::NotValidForName))
    }
}

/// Strict RFC 6125 / WebPKI DNS SAN matching:
/// - Case-insensitive ASCII comparison.
/// - Only a bare leftmost `*` wildcard (`*.example.com`) is permitted, requiring
///   at least two labels after `*.` and matching exactly one non-empty label.
/// - Rejects partial-label wildcards (`f*.example.com`), non-leftmost wildcards,
///   multi-level matches (`a.b.example.com`), apex matches (`example.com`),
///   and absolute presented SANs (trailing dot).
fn dns_san_matches(pattern: &str, reference: &str) -> bool {
    let reference = reference.strip_suffix('.').unwrap_or(reference);
    if !is_valid_dns_reference(reference) || !is_valid_dns_san(pattern) {
        return false;
    }

    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some((ref_left, ref_rest)) = reference.split_once('.') else {
            return false;
        };
        !ref_left.is_empty() && ref_rest.eq_ignore_ascii_case(suffix)
    } else {
        pattern.eq_ignore_ascii_case(reference)
    }
}

fn is_valid_dns_reference(name: &str) -> bool {
    validate_dns_labels(name, false)
}

fn is_valid_dns_san(pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Require at least two labels after `*.` (e.g. `*.example.com`, not `*.com`).
        if !suffix.contains('.') || suffix.contains('*') {
            return false;
        }
        validate_dns_labels(suffix, true)
    } else if pattern.contains('*') {
        false
    } else {
        validate_dns_labels(pattern, true)
    }
}

fn validate_dns_labels(name: &str, allow_underscore: bool) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let mut last_label = "";
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        for &b in bytes {
            let valid = b.is_ascii_alphanumeric() || b == b'-' || (allow_underscore && b == b'_');
            if !valid {
                return false;
            }
        }
        last_label = label;
    }
    // Final label must not be all-numeric (avoids confusion with IPv4 literals).
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

fn is_supported_tls13_scheme(scheme: SignatureScheme) -> bool {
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
}

fn is_supported_tls12_scheme(scheme: SignatureScheme) -> bool {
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
}

/// TLS 1.3 requires `digitalSignature` when the leaf carries `keyUsage`.
fn require_tls13_digital_signature(cert: &Certificate) -> Result<(), Error> {
    let Some(extension) = cert.tbs().extension(oid::OID_KEY_USAGE) else {
        return Ok(());
    };
    match KeyUsage::parse(&extension.value) {
        Ok(usage) if usage.digital_signature => Ok(()),
        Ok(_) => Err(Error::InvalidCertificate(CertificateError::BadSignature)),
        Err(_) => Err(Error::InvalidCertificate(CertificateError::BadEncoding)),
    }
}

fn verify_handshake_signature(
    message: &[u8],
    cert_der: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    is_tls13: bool,
) -> Result<HandshakeSignatureValid, Error> {
    verify_handshake_signature_parts(message, cert_der, dss.scheme, dss.signature(), is_tls13)
}

fn verify_handshake_signature_parts(
    message: &[u8],
    cert_der: &CertificateDer<'_>,
    scheme: SignatureScheme,
    sig: &[u8],
    is_tls13: bool,
) -> Result<HandshakeSignatureValid, Error> {
    if is_tls13 && !is_supported_tls13_scheme(scheme) {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
    if !is_tls13 && !is_supported_tls12_scheme(scheme) {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }

    let cert = parse_cert(cert_der)?;
    if is_tls13 {
        require_tls13_digital_signature(&cert)?;
    }
    let pub_key = cert.public_key();

    let result = match (scheme, pub_key) {
        // ECDSA: TLS 1.3 binds the exact curve to the scheme; TLS 1.2 does not.
        (SignatureScheme::ECDSA_NISTP256_SHA256, PublicKey::Ec(ec))
            if !is_tls13 || ec.curve() == CurveId::P256 =>
        {
            verify_ecdsa(ec, DigestId::Sha256, message, sig)
        }
        (SignatureScheme::ECDSA_NISTP384_SHA384, PublicKey::Ec(ec))
            if !is_tls13 || ec.curve() == CurveId::P384 =>
        {
            verify_ecdsa(ec, DigestId::Sha384, message, sig)
        }
        (SignatureScheme::ECDSA_NISTP521_SHA512, PublicKey::Ec(ec))
            if !is_tls13 || ec.curve() == CurveId::P521 =>
        {
            verify_ecdsa(ec, DigestId::Sha512, message, sig)
        }

        // Ed25519
        (SignatureScheme::ED25519, PublicKey::Ed25519(pk)) => verify_ed25519(pk, message, sig),

        // RSA-PSS (TLS 1.2 and TLS 1.3)
        (SignatureScheme::RSA_PSS_SHA256, PublicKey::Rsa(rsa)) => {
            verify_rsa_pss(rsa, RsaHash::Sha256, message, sig)
        }
        (SignatureScheme::RSA_PSS_SHA384, PublicKey::Rsa(rsa)) => {
            verify_rsa_pss(rsa, RsaHash::Sha384, message, sig)
        }
        (SignatureScheme::RSA_PSS_SHA512, PublicKey::Rsa(rsa)) => {
            verify_rsa_pss(rsa, RsaHash::Sha512, message, sig)
        }

        // RSA-PKCS1 v1.5 (TLS 1.2 only; already blocked for TLS 1.3 above)
        (SignatureScheme::RSA_PKCS1_SHA256, PublicKey::Rsa(rsa)) if !is_tls13 => {
            verify_rsa_pkcs1(rsa, RsaHash::Sha256, message, sig)
        }
        (SignatureScheme::RSA_PKCS1_SHA384, PublicKey::Rsa(rsa)) if !is_tls13 => {
            verify_rsa_pkcs1(rsa, RsaHash::Sha384, message, sig)
        }
        (SignatureScheme::RSA_PKCS1_SHA512, PublicKey::Rsa(rsa)) if !is_tls13 => {
            verify_rsa_pkcs1(rsa, RsaHash::Sha512, message, sig)
        }

        // ML-DSA (TLS 1.3)
        (SignatureScheme::ML_DSA_44, PublicKey::MlDsa(pk))
            if pk.variant() == MlDsaVariant::MlDsa44 =>
        {
            verify_ml_dsa(pk, message, sig)
        }
        (SignatureScheme::ML_DSA_65, PublicKey::MlDsa(pk))
            if pk.variant() == MlDsaVariant::MlDsa65 =>
        {
            verify_ml_dsa(pk, message, sig)
        }
        (SignatureScheme::ML_DSA_87, PublicKey::MlDsa(pk))
            if pk.variant() == MlDsaVariant::MlDsa87 =>
        {
            verify_ml_dsa(pk, message, sig)
        }

        _ => {
            return Err(Error::InvalidCertificate(CertificateError::BadSignature));
        }
    };

    result
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use crown::ecdsa::EcdsaPrivateKey;
    use crown::ed25519::Ed25519PrivateKey;
    use crown::error::CryptoResult;
    use crown::ml_dsa::MlDsaPrivateKey;
    use crown::pki::asn1::time::Asn1Time;
    use crown::rng::CryptoRng;
    use crown::x509::{
        CertificateBuilder, Hash as X509Hash, Name, PrivateKey, SignatureAlgorithm as X509SigAlg,
        SubjectPublicKeyInfo,
    };

    use super::*;

    struct TestRng(u64);

    impl TestRng {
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

    fn self_signed_cert(key: &PrivateKey, sig_alg: X509SigAlg) -> CertificateDer<'static> {
        let name = Name::from_common_name("sig-test.example.com");
        let spki = SubjectPublicKeyInfo::from_public_key(&key.public_key().unwrap()).unwrap();
        let mut rng = TestRng::new(0x5645_5249);
        let cert = CertificateBuilder::new(name.clone(), spki, sig_alg)
            .serial(alloc::vec![1])
            .validity(
                Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
                Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap(),
            )
            .issuer(name)
            .sign(key, &mut rng)
            .unwrap();
        CertificateDer::from(cert.encode())
    }

    #[test]
    fn dns_san_matching_and_boundary_rules() {
        assert!(dns_san_matches("example.com", "example.com"));
        assert!(dns_san_matches("Example.COM", "example.com"));
        assert!(dns_san_matches("example.com", "example.com."));
        assert!(!dns_san_matches("example.com.", "example.com"));

        assert!(dns_san_matches("*.example.com", "foo.example.com"));
        assert!(dns_san_matches("*.example.com", "FOO.EXAMPLE.COM"));
        assert!(!dns_san_matches("*.example.com", "example.com"));
        assert!(!dns_san_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_san_matches("f*.example.com", "foo.example.com"));
        assert!(!dns_san_matches("*o.example.com", "foo.example.com"));
        assert!(!dns_san_matches("a.*.example.com", "a.b.example.com"));
        assert!(!dns_san_matches("*.*.example.com", "a.b.example.com"));
        assert!(!dns_san_matches("*.com", "example.com"));
        assert!(!dns_san_matches("*", "example"));

        // Label length boundaries (63 valid vs 64 invalid) and total length (253 vs 254).
        let label_63 = "a".repeat(63);
        let label_64 = "a".repeat(64);
        assert!(dns_san_matches(
            &format!("{label_63}.com"),
            &format!("{label_63}.com")
        ));
        assert!(!dns_san_matches(
            &format!("{label_64}.com"),
            &format!("{label_64}.com")
        ));
        let name_253 = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(61),
            "b".repeat(61),
            "c".repeat(61),
            "d".repeat(63)
        );
        assert_eq!(name_253.len(), 253);
        assert!(dns_san_matches(&name_253, &name_253));
        let name_254 = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(62),
            "b".repeat(61),
            "c".repeat(61),
            "d".repeat(63)
        );
        assert_eq!(name_254.len(), 254);
        assert!(!dns_san_matches(&name_254, &name_254));

        // Leading/trailing hyphen, empty label, numeric TLD, double dot, non-ASCII, underscore ref.
        assert!(!dns_san_matches("-foo.example.com", "-foo.example.com"));
        assert!(!dns_san_matches("foo-.example.com", "foo-.example.com"));
        assert!(!dns_san_matches("a..example.com", "a..example.com"));
        assert!(!dns_san_matches("foo.123", "foo.123"));
        assert!(!dns_san_matches("example.com", "example.com.."));
        assert!(!dns_san_matches("éxample.com", "éxample.com"));
        assert!(!dns_san_matches("_svc.example.com", "_svc.example.com"));
    }

    #[test]
    fn unix_time_i64_boundary() {
        let max_valid =
            UnixTime::since_unix_epoch(core::time::Duration::from_secs(i64::MAX as u64));
        assert_eq!(unix_time_to_i64(max_valid), Ok(i64::MAX));

        let first_overflow =
            UnixTime::since_unix_epoch(core::time::Duration::from_secs((i64::MAX as u64) + 1));
        assert_eq!(
            unix_time_to_i64(first_overflow),
            Err(Error::InvalidCertificate(CertificateError::Expired))
        );
    }

    #[test]
    fn handshake_signature_protocol_restrictions_and_tamper_rejection() {
        let msg = b"tls handshake transcript";
        let mut rng = TestRng::new(0x5349_4731);

        // 1. Ed25519 valid & tampered; TLS 1.3 rejects RSA_PKCS1_*; TLS 1.2 rejects ML_DSA_*.
        let ed_sk = Ed25519PrivateKey::from_bytes([0x51u8; 32]);
        let ed_sig = ed_sk.sign(msg).as_bytes().to_vec();
        let ed_key = PrivateKey::Ed25519(ed_sk);
        let ed_cert = self_signed_cert(&ed_key, X509SigAlg::Ed25519);

        assert!(verify_handshake_signature_parts(
            msg,
            &ed_cert,
            SignatureScheme::ED25519,
            &ed_sig,
            true
        )
        .is_ok());
        assert!(verify_handshake_signature_parts(
            msg,
            &ed_cert,
            SignatureScheme::ED25519,
            &ed_sig,
            false
        )
        .is_ok());

        let mut ed_sig_bad = ed_sig;
        ed_sig_bad[0] ^= 0x01;
        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &ed_cert,
                SignatureScheme::ED25519,
                &ed_sig_bad,
                true
            )
            .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &ed_cert,
                SignatureScheme::ED25519,
                &ed_sig_bad,
                false
            )
            .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );

        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &ed_cert,
                SignatureScheme::RSA_PKCS1_SHA256,
                &[0u8; 256],
                true
            )
            .unwrap_err(),
            Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)
        );

        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &ed_cert,
                SignatureScheme::ML_DSA_65,
                &[0u8; 32],
                false
            )
            .unwrap_err(),
            Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)
        );

        // 2. ECDSA P-256 cert signed with SHA-384:
        //    TLS 1.3 MUST reject curve/scheme mismatch; TLS 1.2 MUST accept valid cross-curve sig.
        let p256_sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &[0x24u8; 32]).unwrap();
        let p256_sha384_sig = p256_sk
            .sign(DigestId::Sha384, msg, &mut rng)
            .unwrap()
            .to_der();
        let p256_key = PrivateKey::Ec(p256_sk);
        let p256_cert = self_signed_cert(&p256_key, X509SigAlg::Ecdsa(X509Hash::Sha256));

        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &p256_cert,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                &p256_sha384_sig,
                true
            )
            .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        assert!(verify_handshake_signature_parts(
            msg,
            &p256_cert,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &p256_sha384_sig,
            false
        )
        .is_ok());

        // 3. ML-DSA-65 cert: valid succeeds, tampered fails, wrong variant scheme fails.
        let mldsa_sk = MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa65, &[0x65u8; 32]).unwrap();
        let mldsa_sig = mldsa_sk.sign(msg, b"", None).unwrap();
        let mldsa_key = PrivateKey::MlDsa(mldsa_sk);
        let mldsa_cert = self_signed_cert(&mldsa_key, X509SigAlg::MlDsa(MlDsaVariant::MlDsa65));

        assert!(verify_handshake_signature_parts(
            msg,
            &mldsa_cert,
            SignatureScheme::ML_DSA_65,
            &mldsa_sig,
            true
        )
        .is_ok());
        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &mldsa_cert,
                SignatureScheme::ML_DSA_44,
                &mldsa_sig,
                true
            )
            .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );

        let mut mldsa_sig_bad = mldsa_sig;
        mldsa_sig_bad[0] ^= 0x01;
        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &mldsa_cert,
                SignatureScheme::ML_DSA_65,
                &mldsa_sig_bad,
                true
            )
            .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );

        // 4. RSA-2048 PKCS#1 v1.5: TLS 1.2 accepts SHA-256/384/512 & rejects tampered;
        //    TLS 1.3 rejects even a valid RSA-PKCS1 signature as unadvertised.
        let rsa_sk = crown::rsa::RsaPrivateKey::generate(2048, 65537, &mut rng).unwrap();
        let rsa_cert = self_signed_cert(
            &PrivateKey::Rsa(rsa_sk.clone()),
            X509SigAlg::RsaPkcs1v15(X509Hash::Sha256),
        );
        for (scheme, hash_fn) in [
            (
                SignatureScheme::RSA_PKCS1_SHA256,
                crown::envelope::EvpHash::new_sha256 as crown::envelope::HashFactory,
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA384,
                crown::envelope::EvpHash::new_sha384 as crown::envelope::HashFactory,
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA512,
                crown::envelope::EvpHash::new_sha512 as crown::envelope::HashFactory,
            ),
        ] {
            let mut sig = rsa_sk
                .sign_pkcs1v15_blinded(hash_fn, msg, &mut rng)
                .unwrap();
            assert!(verify_handshake_signature_parts(msg, &rsa_cert, scheme, &sig, false).is_ok());
            assert_eq!(
                verify_handshake_signature_parts(msg, &rsa_cert, scheme, &sig, true).unwrap_err(),
                Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)
            );
            sig[0] ^= 0x01;
            assert_eq!(
                verify_handshake_signature_parts(msg, &rsa_cert, scheme, &sig, false).unwrap_err(),
                Error::InvalidCertificate(CertificateError::BadSignature)
            );
        }

        // Malformed certificate DER rejected as BadEncoding; VerifyError::CertificateSignatureFailure maps to BadSignature.
        assert_eq!(
            verify_handshake_signature_parts(
                msg,
                &CertificateDer::from(alloc::vec![0xde, 0xad]),
                SignatureScheme::ED25519,
                &[0u8; 64],
                true,
            )
            .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadEncoding)
        );
        assert_eq!(
            map_verify_error(VerifyError::CertificateSignatureFailure),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
    }
}
