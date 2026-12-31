//! RFC 5280 certificate path validation.
//!
//! A [`Store`] holds trust anchors and CRLs; [`verify_certificate`] builds and
//! validates a chain from a leaf certificate to a trust anchor with
//! OpenSSL `X509_verify_cert` semantics: signature and validity checks, CA
//! basic-constraints/key-usage/path-length checks, extended-key-usage
//! purposes, name constraints, policy processing and CRL/Delta-CRL revocation
//! checking.
//!
//! Network fetching (AIA/CRL Distribution Point downloads) and OCSP are out of
//! scope: intermediates and CRLs are supplied by the caller.

use alloc::string::String;
use alloc::vec::Vec;

use crate::asn1::oid::{self, ObjectIdentifier};
use crate::error::CryptoError;

use super::cert::Certificate;
use super::crl::CertificateList;
use super::extensions::{
    parse_general_names, AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, CrlReason,
    DeltaCrlIndicator, ExtendedKeyUsage, Extension, GeneralName, InhibitAnyPolicy,
    IssuingDistributionPoint, KeyUsage, NameConstraints, PolicyConstraints, PolicyMappings,
};
use super::Hash;

/// Certificate purpose, mirroring OpenSSL's `X509_PURPOSE_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Purpose {
    /// Any purpose: no extended-key-usage requirement.
    #[default]
    Any,
    /// TLS server (`serverAuth`).
    SslServer,
    /// TLS client (`clientAuth`).
    SslClient,
    /// S/MIME signing (`emailProtection`).
    SmimeSign,
    /// S/MIME encryption (`emailProtection`).
    SmimeEncrypt,
    /// Code signing (`codeSigning`).
    CodeSigning,
    /// OCSP responder (`ocspSigning`).
    OcspHelper,
    /// RFC 3161 timestamp authority (`timeStamping`).
    TimeStamping,
    /// CRL signing; the certificate must be a CA.
    CrlSign,
}

impl Purpose {
    fn eku_oid(self) -> Option<&'static [u64]> {
        Some(match self {
            Purpose::Any => return None,
            Purpose::CrlSign => return None,
            Purpose::SslServer => oid::OID_KP_SERVER_AUTH,
            Purpose::SslClient => oid::OID_KP_CLIENT_AUTH,
            Purpose::SmimeSign | Purpose::SmimeEncrypt => oid::OID_KP_EMAIL_PROTECTION,
            Purpose::CodeSigning => oid::OID_KP_CODE_SIGNING,
            Purpose::OcspHelper => oid::OID_KP_OCSP_SIGNING,
            Purpose::TimeStamping => oid::OID_KP_TIME_STAMPING,
        })
    }

    fn requires_ca(self) -> bool {
        matches!(self, Purpose::CrlSign)
    }
}

/// Verification flags, mirroring the commonly used `X509_V_FLAG_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyFlags {
    /// Check the leaf certificate for revocation.
    pub crl_check: bool,
    /// Check every certificate in the chain (except the trust anchor).
    pub crl_check_all: bool,
    /// Enable certificate policy processing.
    pub policy_check: bool,
    /// Require an explicit policy.
    pub explicit_policy: bool,
    /// Inhibit policy mapping from the start (`X509_V_FLAG_INHIBIT_MAP`).
    pub inhibit_map: bool,
    /// Inhibit `anyPolicy` from the start.
    pub inhibit_any_policy: bool,
    /// Stricter extension checks (all CAs must have `basicConstraints`).
    pub x509_strict: bool,
    /// Accept a chain that ends in a non-self-signed trusted certificate
    /// (`X509_V_FLAG_PARTIAL_CHAIN`): any store certificate that issued the
    /// previous element terminates the chain.
    pub partial_chain: bool,
}

/// A set of trust anchors and CRLs used for path validation.
#[derive(Debug, Clone, Default)]
pub struct Store {
    trusted: Vec<Certificate>,
    crls: Vec<CertificateList>,
    #[cfg(feature = "platform-cert")]
    system_pool: bool,
}

impl Store {
    /// An empty store.
    pub fn new() -> Self {
        Store::default()
    }

    #[cfg(all(
        feature = "platform-cert",
        any(target_os = "macos", target_os = "ios", target_os = "windows")
    ))]
    pub(super) fn new_system_pool() -> Self {
        Store {
            trusted: Vec::new(),
            crls: Vec::new(),
            system_pool: true,
        }
    }

    /// Return a copy of the operating system certificate store, modeled after
    /// Go's `crypto/x509.SystemCertPool`.
    ///
    /// - On Unix-like platforms (Linux, BSD, Solaris, Android), loads trust
    ///   anchors from `SSL_CERT_FILE` / `SSL_CERT_DIR` or standard OS bundle
    ///   locations.
    /// - On macOS, iOS, and Windows, delegates path validation to the OS
    ///   platform verifier APIs (`Security.framework` / `crypt32.dll`), unless
    ///   `SSL_CERT_FILE` or `SSL_CERT_DIR` is set to override the platform
    ///   store. Additional roots added via [`Self::add_trusted_certificate`] or
    ///   [`Self::append_certs_from_pem`] are checked by `crown`'s pure-Rust
    ///   verifier if the platform verifier does not accept a chain.
    ///
    /// Mutations to the returned [`Store`] only affect that instance.
    #[cfg(feature = "platform-cert")]
    #[cfg_attr(docsrs, doc(cfg(feature = "platform-cert")))]
    pub fn system() -> crate::error::CryptoResult<Self> {
        super::system::system_store()
    }

    /// Report whether this store delegates to the OS platform verifier on
    /// macOS, iOS, and Windows.
    #[cfg(feature = "platform-cert")]
    #[cfg_attr(docsrs, doc(cfg(feature = "platform-cert")))]
    pub fn is_system_pool(&self) -> bool {
        self.system_pool
    }

    /// Add a trust anchor (deduplicating byte-identical certificates).
    pub fn add_trusted_certificate(&mut self, certificate: Certificate) {
        self.add_trusted_certificate_dedup(certificate);
    }

    pub(super) fn add_trusted_certificate_dedup(&mut self, certificate: Certificate) {
        let already_present = self.trusted.iter().any(|existing| {
            same_certificate(existing, &certificate)
                && existing.signature_algorithm() == certificate.signature_algorithm()
                && existing.signature() == certificate.signature()
        });
        if !already_present {
            self.trusted.push(certificate);
        }
    }

    /// Parse a series of PEM-encoded `CERTIFICATE` blocks from `pem_certs`,
    /// append all valid certificates to this store (deduplicating identical
    /// certificates), and report whether at least one certificate was parsed.
    ///
    /// Malformed or unclosed blocks, leading UTF-8 BOMs, blocks carrying
    /// RFC 1421 headers, non-certificate PEM blocks, non-UTF-8 surrounding
    /// comments, and certificates that fail X.509 parsing are skipped without
    /// aborting the remaining input, matching Go's
    /// `CertPool.AppendCertsFromPEM`.
    #[must_use]
    pub fn append_certs_from_pem(&mut self, pem_certs: &[u8]) -> bool {
        fn trim_ascii(mut line: &[u8]) -> &[u8] {
            while let Some((&first, rest)) = line.split_first() {
                if first.is_ascii_whitespace() {
                    line = rest;
                } else {
                    break;
                }
            }
            while let Some((&last, rest)) = line.split_last() {
                if last.is_ascii_whitespace() {
                    line = rest;
                } else {
                    break;
                }
            }
            line
        }

        let pem_certs = pem_certs.strip_prefix(b"\xef\xbb\xbf").unwrap_or(pem_certs);
        let mut ok = false;
        let mut lines = pem_certs.split(|&b| b == b'\n');
        while let Some(raw_line) = lines.next() {
            let line = trim_ascii(raw_line);
            let Some(rest) = line.strip_prefix(b"-----BEGIN ") else {
                continue;
            };
            let Some(label) = rest.strip_suffix(b"-----") else {
                continue;
            };

            let after_begin = lines.clone();
            let mut b64 = Vec::new();
            let mut has_headers = false;
            let mut saw_valid_end = false;
            let mut matched_end = false;

            for inner_raw in lines.by_ref() {
                let inner = trim_ascii(inner_raw);
                if let Some(end_rest) = inner.strip_prefix(b"-----END ") {
                    if let Some(end_label) = end_rest.strip_suffix(b"-----") {
                        saw_valid_end = true;
                        matched_end = end_label == label;
                    }
                    break;
                }
                if inner
                    .strip_prefix(b"-----BEGIN ")
                    .is_some_and(|r| r.ends_with(b"-----"))
                {
                    break;
                }
                if inner.contains(&b':') {
                    has_headers = true;
                    continue;
                }
                for &b in inner {
                    if !b.is_ascii_whitespace() {
                        b64.push(b);
                    }
                }
            }

            if !saw_valid_end {
                // Mirrors Go's `pem.Decode`: when a `-----BEGIN` line has no
                // closing `-----END` line, resume scanning immediately after
                // that `-----BEGIN` line so subsequent valid blocks are preserved.
                lines = after_begin;
                continue;
            }
            if !matched_end || has_headers || label != b"CERTIFICATE" {
                continue;
            }
            let Ok(b64_str) = core::str::from_utf8(&b64) else {
                continue;
            };
            let Ok(der) = crate::asn1::pem::base64_decode(b64_str) else {
                continue;
            };
            let Ok(cert) = Certificate::parse(&der) else {
                continue;
            };
            self.add_trusted_certificate_dedup(cert);
            ok = true;
        }
        ok
    }

    /// Add a CRL to the revocation set.
    pub fn add_crl(&mut self, crl: CertificateList) {
        self.crls.push(crl);
    }

    /// Add several CRLs.
    pub fn add_crls(&mut self, crls: impl IntoIterator<Item = CertificateList>) {
        self.crls.extend(crls);
    }

    /// The configured trust anchors.
    pub fn trusted_certificates(&self) -> &[Certificate] {
        &self.trusted
    }

    /// The configured CRLs.
    pub fn crls(&self) -> &[CertificateList] {
        &self.crls
    }

    fn matching_anchors(&self, certificate: &Certificate) -> Vec<&Certificate> {
        self.trusted
            .iter()
            .filter(|anchor| {
                anchor.subject().canonical_eq(certificate.subject())
                    && same_public_key(anchor, certificate)
            })
            .collect()
    }
}

/// Inputs for [`verify_certificate`].
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// Verification time as Unix seconds; `None` uses the system clock (or
    /// disables time checks when built without `std`).
    pub time: Option<i64>,
    /// Maximum chain length including the leaf (OpenSSL's default is 100).
    pub max_depth: usize,
    /// Required purpose of the leaf certificate.
    pub purpose: Purpose,
    /// Verification flags.
    pub flags: VerifyFlags,
    /// Intermediate certificates supplied by the caller.
    pub untrusted: Vec<Certificate>,
    /// Extra CRLs supplied by the caller.
    pub untrusted_crls: Vec<CertificateList>,
    /// Initial policy set for policy processing; empty means `anyPolicy`.
    pub initial_policy_set: Vec<ObjectIdentifier>,
    /// Optional DNS hostname (or IP literal) that the leaf certificate must
    /// match (failing with [`VerifyError::HostnameMismatch`] on mismatch).
    pub dns_name: Option<String>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            time: None,
            max_depth: 100,
            purpose: Purpose::Any,
            flags: VerifyFlags::default(),
            untrusted: Vec::new(),
            untrusted_crls: Vec::new(),
            initial_policy_set: Vec::new(),
            dns_name: None,
        }
    }
}

impl VerifyOptions {
    /// Options with a fixed verification time.
    #[must_use]
    pub fn at(time: i64) -> Self {
        VerifyOptions {
            time: Some(time),
            ..Default::default()
        }
    }

    /// Set the required leaf purpose.
    #[must_use]
    pub fn purpose(mut self, purpose: Purpose) -> Self {
        self.purpose = purpose;
        self
    }

    /// Set the flags.
    #[must_use]
    pub fn flags(mut self, flags: VerifyFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Add an untrusted intermediate.
    #[must_use]
    pub fn untrusted(mut self, certificate: Certificate) -> Self {
        self.untrusted.push(certificate);
        self
    }

    /// Add an untrusted CRL.
    #[must_use]
    pub fn untrusted_crl(mut self, crl: CertificateList) -> Self {
        self.untrusted_crls.push(crl);
        self
    }

    /// Set the expected DNS hostname (or IP literal) for the leaf certificate.
    #[must_use]
    pub fn dns_name(mut self, name: impl Into<String>) -> Self {
        self.dns_name = Some(name.into());
        self
    }
}

/// A successful verification.
#[derive(Debug, Clone)]
pub struct VerifyResult {
    /// The validated chain, leaf first and trust anchor last (never empty).
    chain: Vec<Certificate>,
}

impl VerifyResult {
    /// Borrow the validated certificate chain, leaf first and trust anchor last.
    #[must_use]
    pub fn chain(&self) -> &[Certificate] {
        &self.chain
    }

    /// Consume the result and return the validated certificate chain.
    #[must_use]
    pub fn into_chain(self) -> Vec<Certificate> {
        self.chain
    }

    /// The trust anchor (the last chain element).
    #[must_use]
    pub fn trust_anchor(&self) -> &Certificate {
        self.chain.last().expect("verified chains are never empty")
    }

    /// The leaf certificate.
    #[must_use]
    pub fn leaf(&self) -> &Certificate {
        self.chain.first().expect("verified chains are never empty")
    }
}

/// Path validation errors, with the OpenSSL `X509_V_ERR_*` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT (2).
    UnableToGetIssuerCertificate,
    /// X509_V_ERR_UNABLE_TO_GET_CRL (3).
    UnableToGetCrl,
    /// X509_V_ERR_CERT_SIGNATURE_FAILURE (7).
    CertificateSignatureFailure,
    /// X509_V_ERR_CRL_SIGNATURE_FAILURE (8).
    CrlSignatureFailure,
    /// X509_V_ERR_CERT_NOT_YET_VALID (9).
    CertificateNotYetValid,
    /// X509_V_ERR_CERT_HAS_EXPIRED (10).
    CertificateExpired,
    /// X509_V_ERR_CRL_NOT_YET_VALID (11).
    CrlNotYetValid,
    /// X509_V_ERR_CRL_HAS_EXPIRED (12).
    CrlExpired,
    /// X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT (18).
    DepthZeroSelfSignedCertificate,
    /// X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN (19).
    SelfSignedCertificateInChain,
    /// X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY (20).
    UnableToGetIssuerCertificateLocally,
    /// X509_V_ERR_CERT_REVOKED (23).
    CertificateRevoked,
    /// X509_V_ERR_PATH_LENGTH_EXCEEDED (25).
    PathLengthExceeded,
    /// X509_V_ERR_INVALID_PURPOSE (26).
    InvalidPurpose,
    /// X509_V_ERR_CERT_UNTRUSTED (27).
    CertificateUntrusted,
    /// X509_V_ERR_AKID_SKID_MISMATCH (30).
    AuthorityKeyIdentifierMismatch,
    /// X509_V_ERR_KEYUSAGE_NO_CERTSIGN (32).
    KeyUsageNoCertSign,
    /// X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION (34).
    UnhandledCriticalExtension,
    /// X509_V_ERR_KEYUSAGE_NO_CRL_SIGN (35).
    KeyUsageNoCrlSign,
    /// X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION (36).
    UnhandledCriticalCrlExtension,
    /// X509_V_ERR_INVALID_NON_CA (37).
    InvalidNonCa,
    /// X509_V_ERR_INVALID_POLICY_EXTENSION (42).
    InvalidPolicyExtension,
    /// X509_V_ERR_NO_EXPLICIT_POLICY (43).
    NoExplicitPolicy,
    /// X509_V_ERR_DIFFERENT_CRL_SCOPE (44).
    DifferentCrlScope,
    /// X509_V_ERR_PERMITTED_VIOLATION (47).
    PermittedViolation,
    /// X509_V_ERR_EXCLUDED_VIOLATION (48).
    ExcludedViolation,
    /// X509_V_ERR_SUBTREE_MINMAX (49).
    UnsupportedConstraintDistance,
    /// X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE (51).
    UnsupportedConstraintType,
    /// X509_V_ERR_UNSUPPORTED_NAME_SYNTAX (53).
    UnsupportedNameSyntax,
    /// X509_V_ERR_HOSTNAME_MISMATCH (62).
    HostnameMismatch,
    /// X509_V_ERR_INVALID_CA (79).
    InvalidCa,
    /// An error from the underlying parsers or signature checks.
    Other(CryptoError),
}

impl VerifyError {
    /// The OpenSSL error code.
    pub const fn code(&self) -> i32 {
        match self {
            VerifyError::UnableToGetIssuerCertificate => 2,
            VerifyError::UnableToGetCrl => 3,
            VerifyError::CertificateSignatureFailure => 7,
            VerifyError::CrlSignatureFailure => 8,
            VerifyError::CertificateNotYetValid => 9,
            VerifyError::CertificateExpired => 10,
            VerifyError::CrlNotYetValid => 11,
            VerifyError::CrlExpired => 12,
            VerifyError::DepthZeroSelfSignedCertificate => 18,
            VerifyError::SelfSignedCertificateInChain => 19,
            VerifyError::UnableToGetIssuerCertificateLocally => 20,
            VerifyError::CertificateRevoked => 23,
            VerifyError::PathLengthExceeded => 25,
            VerifyError::InvalidPurpose => 26,
            VerifyError::CertificateUntrusted => 27,
            VerifyError::AuthorityKeyIdentifierMismatch => 30,
            VerifyError::KeyUsageNoCertSign => 32,
            VerifyError::UnhandledCriticalExtension => 34,
            VerifyError::KeyUsageNoCrlSign => 35,
            VerifyError::UnhandledCriticalCrlExtension => 36,
            VerifyError::InvalidNonCa => 37,
            VerifyError::InvalidPolicyExtension => 42,
            VerifyError::NoExplicitPolicy => 43,
            VerifyError::DifferentCrlScope => 44,
            VerifyError::PermittedViolation => 47,
            VerifyError::ExcludedViolation => 48,
            VerifyError::UnsupportedConstraintDistance => 49,
            VerifyError::UnsupportedConstraintType => 51,
            VerifyError::UnsupportedNameSyntax => 53,
            VerifyError::HostnameMismatch => 62,
            VerifyError::InvalidCa => 79,
            VerifyError::Other(_) => -1,
        }
    }

    /// The OpenSSL error text for this condition.
    pub const fn text(&self) -> &'static str {
        match self {
            VerifyError::UnableToGetIssuerCertificate => "unable to get issuer certificate",
            VerifyError::UnableToGetCrl => "unable to get certificate CRL",
            VerifyError::CertificateSignatureFailure => "certificate signature failure",
            VerifyError::CrlSignatureFailure => "CRL signature failure",
            VerifyError::CertificateNotYetValid => "certificate is not yet valid",
            VerifyError::CertificateExpired => "certificate has expired",
            VerifyError::CrlNotYetValid => "CRL is not yet valid",
            VerifyError::CrlExpired => "CRL has expired",
            VerifyError::DepthZeroSelfSignedCertificate => "self-signed certificate",
            VerifyError::SelfSignedCertificateInChain => "self-signed certificate in chain",
            VerifyError::UnableToGetIssuerCertificateLocally => {
                "unable to get local issuer certificate"
            }
            VerifyError::CertificateRevoked => "certificate revoked",
            VerifyError::PathLengthExceeded => "path length constraint exceeded",
            VerifyError::InvalidPurpose => "unsupported certificate purpose",
            VerifyError::CertificateUntrusted => "certificate not trusted",
            VerifyError::AuthorityKeyIdentifierMismatch => "authority key identifier mismatch",
            VerifyError::KeyUsageNoCertSign => "key usage does not include certificate signing",
            VerifyError::UnhandledCriticalExtension => "unhandled critical extension",
            VerifyError::KeyUsageNoCrlSign => "key usage does not include CRL signing",
            VerifyError::UnhandledCriticalCrlExtension => "unhandled critical CRL extension",
            VerifyError::InvalidNonCa => "invalid non-CA certificate (has CA markings)",
            VerifyError::InvalidPolicyExtension => "invalid policy extension",
            VerifyError::NoExplicitPolicy => "no explicit policy",
            VerifyError::DifferentCrlScope => "different CRL scope",
            VerifyError::PermittedViolation => "permitted subtree violation",
            VerifyError::ExcludedViolation => "excluded subtree violation",
            VerifyError::UnsupportedConstraintDistance => {
                "name constraints minimum and maximum not supported"
            }
            VerifyError::UnsupportedConstraintType => "unsupported name constraint type",
            VerifyError::UnsupportedNameSyntax => "unsupported or invalid name syntax",
            VerifyError::HostnameMismatch => "hostname mismatch",
            VerifyError::InvalidCa => "invalid CA certificate",
            VerifyError::Other(_) => "certificate verification error",
        }
    }
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VerifyError::Other(error) => write!(f, "{}", error),
            _ => f.write_str(self.text()),
        }
    }
}

impl core::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            VerifyError::Other(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CryptoError> for VerifyError {
    fn from(error: CryptoError) -> Self {
        VerifyError::Other(error)
    }
}

/// Verify `certificate` against `store` with the given options.
pub fn verify_certificate(
    store: &Store,
    certificate: &Certificate,
    options: &VerifyOptions,
) -> Result<VerifyResult, VerifyError> {
    #[cfg(all(
        feature = "platform-cert",
        any(target_os = "macos", target_os = "ios", target_os = "windows")
    ))]
    if store.system_pool {
        return match super::system::system_verify(store, certificate, options) {
            Ok(chain) => Ok(VerifyResult { chain }),
            Err(sys_err) => fallback_after_system_verify_err(store, certificate, options, sys_err),
        };
    }

    let now = options.time.or_else(system_time);
    let chain = build_and_verify_chain(store, certificate, now, options)?;
    Ok(VerifyResult { chain })
}

#[cfg(any(
    test,
    all(
        feature = "platform-cert",
        any(target_os = "macos", target_os = "ios", target_os = "windows")
    )
))]
pub(super) fn fallback_after_system_verify_err(
    store: &Store,
    certificate: &Certificate,
    options: &VerifyOptions,
    sys_err: VerifyError,
) -> Result<VerifyResult, VerifyError> {
    // An explicit OS distrust or revocation decision must not be overridden
    // by a caller-supplied root that the pure-Rust path would accept.
    if matches!(
        sys_err,
        VerifyError::CertificateUntrusted | VerifyError::CertificateRevoked
    ) {
        return Err(sys_err);
    }
    if store.trusted.is_empty() {
        return Err(sys_err);
    }
    let now = options.time.or_else(system_time);
    match build_and_verify_chain(store, certificate, now, options) {
        Ok(chain) => Ok(VerifyResult { chain }),
        // When caller-supplied extra roots cannot anchor `certificate`
        // either, preserve the platform verifier's specific diagnosis
        // (such as `CertificateExpired`, `CertificateRevoked`,
        // `CertificateUntrusted`, or `InvalidPurpose`) rather than masking
        // it with `UnableToGetIssuerCertificateLocally`.
        Err(
            VerifyError::UnableToGetIssuerCertificateLocally
            | VerifyError::UnableToGetIssuerCertificate
            | VerifyError::DepthZeroSelfSignedCertificate
            | VerifyError::SelfSignedCertificateInChain,
        ) => Err(sys_err),
        Err(build_err) => Err(build_err),
    }
}

#[cfg(any(
    test,
    all(
        feature = "platform-cert",
        any(target_os = "macos", target_os = "ios", target_os = "windows")
    )
))]
pub(super) fn post_check_system_chain(
    store: &Store,
    chain: &[Certificate],
    now: Option<i64>,
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    if chain.is_empty() {
        return Err(VerifyError::Other(CryptoError::PkiError(
            crate::error::PkiError::Other("x509: platform verifier returned empty chain"),
        )));
    }
    if chain.len().saturating_sub(1) > options.max_depth {
        return Err(VerifyError::PathLengthExceeded);
    }
    let required_eku = options.purpose.eku_oid();
    for (index, certificate) in chain.iter().enumerate() {
        check_certificate_time(certificate, now)?;
        check_critical_extensions(certificate, options.flags.policy_check)?;
        if index == 0 {
            check_leaf_purpose(certificate, options)?;
        }
        if let Some(required) = required_eku {
            if let Some(eku) = parse_extended_key_usage(certificate)? {
                if !eku.contains(required) {
                    return Err(VerifyError::InvalidPurpose);
                }
            }
        }
    }
    check_name_constraints(chain, options)?;
    if options.flags.policy_check {
        check_policies(chain, options)?;
    }
    check_revocation(store, chain, now, options)?;
    if let Some(dns_name) = &options.dns_name {
        check_leaf_hostname(&chain[0], dns_name)?;
    }
    Ok(())
}

pub(super) fn system_time() -> Option<i64> {
    #[cfg(feature = "std")]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs() as i64)
    }
    #[cfg(not(feature = "std"))]
    {
        None
    }
}

fn same_public_key(left: &Certificate, right: &Certificate) -> bool {
    let left = left.subject_public_key_info();
    let right = right.subject_public_key_info();
    left.algorithm.oid == right.algorithm.oid && left.key == right.key
}

fn same_certificate(left: &Certificate, right: &Certificate) -> bool {
    left.tbs_der() == right.tbs_der()
}

/// The key identifier OpenSSL computes when no SKI is present.
fn key_identifier(certificate: &Certificate) -> Vec<u8> {
    if let Some(key_id) = certificate.tbs().subject_key_identifier() {
        return key_id;
    }
    Hash::Sha1
        .digest(&certificate.subject_public_key_info().key)
        .unwrap_or_default()
}

/// Maximum DFS states explored while building candidate chains, preventing
/// exponential blowup from hostile pools of identically-named intermediates.
const MAX_CHAIN_BUILD_STATES: usize = 512;

/// Maximum public-key signature verifications while building a chain.
const MAX_CHAIN_BUILD_SIG_CHECKS: usize = 256;

/// Maximum name-constraint comparisons per verification (CVE-2022-4203).
const MAX_NAME_CONSTRAINT_CHECKS: usize = 10_000;

/// Maximum total policy-tree nodes per verification (CVE-2023-0464).
const MAX_POLICY_NODES: usize = 1024;

struct ChainSearch<'a> {
    store: &'a Store,
    now: Option<i64>,
    options: &'a VerifyOptions,
    states_visited: usize,
    sig_checks: usize,
    best_complete_err: Option<VerifyError>,
    best_build_err: Option<VerifyError>,
}

impl<'a> ChainSearch<'a> {
    fn build_err_rank(err: VerifyError) -> u8 {
        match err {
            VerifyError::PathLengthExceeded => 5,
            VerifyError::SelfSignedCertificateInChain => 4,
            VerifyError::UnableToGetIssuerCertificate => 3,
            VerifyError::DepthZeroSelfSignedCertificate => 2,
            VerifyError::UnableToGetIssuerCertificateLocally => 1,
            _ => 0,
        }
    }

    fn complete_err_rank(err: VerifyError) -> u8 {
        // A signature failure means this candidate chain is not authentic.
        // Path-validation errors are only returned after every signature in
        // `check_chain` succeeded, so they outrank a bad signature on another
        // candidate (name-matching issuers are not signature-sorted).
        match err {
            VerifyError::CertificateSignatureFailure => 1,
            _ => 2,
        }
    }

    fn record_complete_err(&mut self, err: VerifyError) {
        match self.best_complete_err {
            None => self.best_complete_err = Some(err),
            Some(prev) if Self::complete_err_rank(err) > Self::complete_err_rank(prev) => {
                self.best_complete_err = Some(err);
            }
            _ => {}
        }
    }

    fn record_build_err(&mut self, err: VerifyError) {
        match self.best_build_err {
            None => self.best_build_err = Some(err),
            Some(prev) if Self::build_err_rank(err) > Self::build_err_rank(prev) => {
                self.best_build_err = Some(err);
            }
            _ => {}
        }
    }

    fn charge_signature(&mut self) -> bool {
        if self.sig_checks >= MAX_CHAIN_BUILD_SIG_CHECKS {
            return false;
        }
        self.sig_checks += 1;
        true
    }

    fn dfs(&mut self, chain: &mut Vec<Certificate>) -> Option<Vec<Certificate>> {
        if self.states_visited >= MAX_CHAIN_BUILD_STATES {
            return None;
        }
        self.states_visited += 1;

        let current = chain.last().expect("chain is never empty").clone();

        // A trusted certificate matching the current chain element terminates
        // the chain when it is self-signed, or — matching OpenSSL's
        // X509_V_FLAG_PARTIAL_CHAIN — when `partial_chain` is set.
        // At depth 0 (the leaf itself), only accept an anchor that is the exact
        // same certificate — never overwrite a forged leaf that merely copied a
        // trust anchor's Subject + SPKI.
        for anchor in self.store.matching_anchors(&current) {
            if chain.len() == 1
                && !(same_certificate(anchor, &current)
                    && anchor.signature_algorithm() == current.signature_algorithm()
                    && anchor.signature() == current.signature())
            {
                continue;
            }
            if anchor.is_self_signed() || self.options.flags.partial_chain {
                let mut candidate = chain.clone();
                let last = candidate.len() - 1;
                candidate[last] = anchor.clone();
                match check_chain(
                    self.store,
                    &candidate,
                    self.now,
                    self.options,
                    &mut self.sig_checks,
                ) {
                    Ok(()) => return Some(candidate),
                    Err(err) => self.record_complete_err(err),
                }
            }
        }

        if current.subject().canonical_eq(current.issuer()) {
            if !self.charge_signature() {
                self.record_build_err(VerifyError::Other(CryptoError::PkiError(
                    crate::error::PkiError::DepthExceeded,
                )));
                return None;
            }
            if current.verify_signature(current.public_key()).is_ok() {
                self.record_build_err(if chain.len() == 1 {
                    VerifyError::DepthZeroSelfSignedCertificate
                } else {
                    VerifyError::SelfSignedCertificateInChain
                });
                return None;
            }
        }

        let candidates = find_issuer_candidates(self.store, chain, self.options);
        if candidates.is_empty() {
            self.record_build_err(if chain.len() == 1 {
                VerifyError::UnableToGetIssuerCertificateLocally
            } else {
                VerifyError::UnableToGetIssuerCertificate
            });
            return None;
        }

        if chain.len() > self.options.max_depth {
            self.record_build_err(VerifyError::PathLengthExceeded);
            return None;
        }

        for (issuer, is_trusted) in candidates {
            if self.states_visited >= MAX_CHAIN_BUILD_STATES {
                break;
            }
            chain.push(issuer);
            // With `partial_chain`, a trusted non-self-signed issuer terminates
            // the chain like a trust anchor.
            if is_trusted && self.options.flags.partial_chain {
                match check_chain(
                    self.store,
                    chain,
                    self.now,
                    self.options,
                    &mut self.sig_checks,
                ) {
                    Ok(()) => return Some(chain.clone()),
                    Err(err) => self.record_complete_err(err),
                }
            }
            // A failing partial-chain check must still search upward.
            if let Some(valid) = self.dfs(chain) {
                return Some(valid);
            }
            chain.pop();
        }

        None
    }
}

fn build_and_verify_chain(
    store: &Store,
    leaf: &Certificate,
    now: Option<i64>,
    options: &VerifyOptions,
) -> Result<Vec<Certificate>, VerifyError> {
    let mut search = ChainSearch {
        store,
        now,
        options,
        states_visited: 0,
        sig_checks: 0,
        best_complete_err: None,
        best_build_err: None,
    };
    let mut chain = alloc::vec![leaf.clone()];
    if let Some(valid_chain) = search.dfs(&mut chain) {
        return Ok(valid_chain);
    }
    Err(search
        .best_complete_err
        .or(search.best_build_err)
        .unwrap_or(VerifyError::UnableToGetIssuerCertificateLocally))
}

/// Ordered candidate issuers for `chain.last()`:
/// trusted roots before untrusted intermediates, signature-valid candidates
/// before unverified fallbacks, and AKI-matching candidates first within each
/// tier. Deduplicates byte-identical certificates and prevents chain loops.
fn find_issuer_candidates(
    store: &Store,
    chain: &[Certificate],
    options: &VerifyOptions,
) -> Vec<(Certificate, bool)> {
    let current = chain.last().expect("chain is never empty");
    let issuer_name = current.issuer();
    let authority = current.tbs().authority_key_identifier();
    let has_aki_selector = authority
        .as_ref()
        .is_some_and(|a| a.key_identifier.is_some() || a.authority_cert_serial.is_some());

    let mut raw: Vec<(&Certificate, bool)> = Vec::new();
    for candidate in store.trusted_certificates() {
        if candidate.subject().canonical_eq(issuer_name)
            && !chain.iter().any(|e| same_certificate(e, candidate))
            && !raw.iter().any(|(e, _)| same_certificate(e, candidate))
        {
            raw.push((candidate, true));
        }
    }
    for candidate in &options.untrusted {
        if candidate.subject().canonical_eq(issuer_name)
            && !chain.iter().any(|e| same_certificate(e, candidate))
            && !raw.iter().any(|(e, _)| same_certificate(e, candidate))
        {
            raw.push((candidate, false));
        }
    }

    let aki_matches = |candidate: &Certificate| -> bool {
        let Some(authority) = &authority else {
            return true;
        };
        if let Some(key_id) = &authority.key_identifier {
            if &key_identifier(candidate) != key_id {
                return false;
            }
        }
        if let Some(serial) = &authority.authority_cert_serial {
            if candidate.serial_number() != serial.as_slice() {
                return false;
            }
        }
        true
    };

    let mut buckets: [Vec<(Certificate, bool)>; 4] = Default::default();
    for (candidate, is_trusted) in raw {
        // AKI is a cheap selector: skip it before any signature verification
        // so mismatched intermediates cannot burn the signature budget.
        let aki_ok = aki_matches(candidate);
        if !aki_ok && has_aki_selector {
            continue;
        }
        let bucket = match (is_trusted, aki_ok) {
            (true, true) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        buckets[bucket].push((candidate.clone(), is_trusted));
    }

    let mut ordered = Vec::new();
    for bucket in buckets {
        ordered.extend(bucket);
    }
    ordered
}

fn parse_basic_constraints(
    certificate: &Certificate,
) -> Result<Option<BasicConstraints>, VerifyError> {
    let Some(extension) = certificate.tbs().extension(oid::OID_BASIC_CONSTRAINTS) else {
        return Ok(None);
    };
    BasicConstraints::parse(&extension.value)
        .map(Some)
        .map_err(VerifyError::Other)
}

fn parse_key_usage(certificate: &Certificate) -> Result<Option<KeyUsage>, VerifyError> {
    let Some(extension) = certificate.tbs().extension(oid::OID_KEY_USAGE) else {
        return Ok(None);
    };
    KeyUsage::parse(&extension.value)
        .map(Some)
        .map_err(VerifyError::Other)
}

fn parse_extended_key_usage(
    certificate: &Certificate,
) -> Result<Option<ExtendedKeyUsage>, VerifyError> {
    let Some(extension) = certificate.tbs().extension(oid::OID_EXTENDED_KEY_USAGE) else {
        return Ok(None);
    };
    ExtendedKeyUsage::parse(&extension.value)
        .map(Some)
        .map_err(VerifyError::Other)
}

fn parse_authority_key_identifier(
    certificate: &Certificate,
) -> Result<Option<AuthorityKeyIdentifier>, VerifyError> {
    let Some(extension) = certificate
        .tbs()
        .extension(oid::OID_AUTHORITY_KEY_IDENTIFIER)
    else {
        return Ok(None);
    };
    AuthorityKeyIdentifier::parse(&extension.value)
        .map(Some)
        .map_err(VerifyError::Other)
}

fn parse_subject_alt_names(
    certificate: &Certificate,
) -> Result<Option<Vec<GeneralName>>, VerifyError> {
    let Some(extension) = certificate.tbs().extension(oid::OID_SUBJECT_ALT_NAME) else {
        return Ok(None);
    };
    parse_general_names(&extension.value)
        .map(Some)
        .map_err(VerifyError::Other)
}

fn check_chain(
    store: &Store,
    chain: &[Certificate],
    now: Option<i64>,
    options: &VerifyOptions,
    sig_checks: &mut usize,
) -> Result<(), VerifyError> {
    if chain.is_empty() {
        return Err(VerifyError::Other(CryptoError::PkiError(
            crate::error::PkiError::MalformedCertificate,
        )));
    }
    if chain.len().saturating_sub(1) > options.max_depth {
        return Err(VerifyError::PathLengthExceeded);
    }
    let anchor_index = chain.len() - 1;
    let required_eku = options.purpose.eku_oid();
    for (index, certificate) in chain.iter().enumerate() {
        check_certificate_time(certificate, now)?;
        check_critical_extensions(certificate, options.flags.policy_check)?;
        if index == 0 {
            check_leaf_purpose(certificate, options)?;
        } else {
            check_ca(certificate, index, chain, options.flags.x509_strict)?;
            check_authority_key_identifier(&chain[index - 1], certificate)?;
            if let Some(required) = required_eku {
                if let Some(eku) = parse_extended_key_usage(certificate)? {
                    if !eku.contains(required) {
                        return Err(VerifyError::InvalidPurpose);
                    }
                }
            }
        }
        if index < anchor_index {
            let issuer = &chain[index + 1];
            // Signatures are verified once here (AKI was already filtered while
            // the chain was built) so candidate sorting does not repeat them.
            if *sig_checks >= MAX_CHAIN_BUILD_SIG_CHECKS {
                return Err(VerifyError::Other(CryptoError::PkiError(
                    crate::error::PkiError::DepthExceeded,
                )));
            }
            *sig_checks += 1;
            match certificate.verify_signature(issuer.public_key()) {
                Ok(()) => {}
                Err(CryptoError::AuthenticationFailed) => {
                    return Err(VerifyError::CertificateSignatureFailure);
                }
                Err(err) => return Err(VerifyError::Other(err)),
            }
        }
    }
    check_name_constraints(chain, options)?;
    if options.flags.policy_check {
        check_policies(chain, options)?;
    }
    check_revocation(store, chain, now, options)?;
    if let Some(dns_name) = &options.dns_name {
        check_leaf_hostname(&chain[0], dns_name)?;
    }
    Ok(())
}

fn check_leaf_hostname(leaf: &Certificate, expected: &str) -> Result<(), VerifyError> {
    if let Some(ip) = super::matching::parse_ip(expected) {
        if leaf.check_ip(&ip) {
            Ok(())
        } else {
            Err(VerifyError::HostnameMismatch)
        }
    } else if leaf.check_host_web_pki(expected) {
        Ok(())
    } else {
        Err(VerifyError::HostnameMismatch)
    }
}

fn check_certificate_time(certificate: &Certificate, now: Option<i64>) -> Result<(), VerifyError> {
    let validity = certificate.validity();
    if validity.not_before.to_unix() > validity.not_after.to_unix() {
        return Err(VerifyError::CertificateExpired);
    }
    let Some(now) = now else {
        return Ok(());
    };
    if now < validity.not_before.to_unix() {
        return Err(VerifyError::CertificateNotYetValid);
    }
    if now > validity.not_after.to_unix() {
        return Err(VerifyError::CertificateExpired);
    }
    Ok(())
}

/// Extensions crown understands well enough to accept as critical.
///
/// `OID_TLS_FEATURE` (RFC 7633, e.g. OCSP Must-Staple) is deliberately excluded
/// because path validation does not verify TLS handshake feature satisfaction.
fn is_known_critical_extension(oid: &ObjectIdentifier, policy_check: bool) -> bool {
    const KNOWN: &[&[u64]] = &[
        oid::OID_BASIC_CONSTRAINTS,
        oid::OID_KEY_USAGE,
        oid::OID_EXTENDED_KEY_USAGE,
        oid::OID_SUBJECT_ALT_NAME,
        oid::OID_ISSUER_ALT_NAME,
        oid::OID_SUBJECT_KEY_IDENTIFIER,
        oid::OID_AUTHORITY_KEY_IDENTIFIER,
        oid::OID_CRL_DISTRIBUTION_POINTS,
        oid::OID_AUTHORITY_INFO_ACCESS,
        oid::OID_SUBJECT_INFO_ACCESS,
        oid::OID_CERTIFICATE_POLICIES,
        oid::OID_NAME_CONSTRAINTS,
        oid::OID_FRESHEST_CRL,
        oid::OID_OCSP_NOCHECK,
        oid::OID_SUBJECT_DIRECTORY_ATTRIBUTES,
        oid::OID_NO_REV_AVAIL,
    ];
    if KNOWN.iter().any(|known| oid.matches(known)) {
        return true;
    }
    // Policy extensions are only "handled" when policy processing is enabled.
    policy_check
        && (oid.matches(oid::OID_POLICY_CONSTRAINTS)
            || oid.matches(oid::OID_INHIBIT_ANY_POLICY)
            || oid.matches(oid::OID_POLICY_MAPPINGS))
}

fn check_critical_extensions(
    certificate: &Certificate,
    policy_check: bool,
) -> Result<(), VerifyError> {
    for extension in certificate.extensions() {
        if !extension.critical {
            continue;
        }
        if !is_known_critical_extension(&extension.oid, policy_check) {
            return Err(VerifyError::UnhandledCriticalExtension);
        }
        match extension.parsed() {
            Ok(super::extensions::ParsedExtension::Other) => {
                return Err(VerifyError::UnhandledCriticalExtension);
            }
            Ok(_) => {}
            Err(err) => return Err(VerifyError::Other(err)),
        }
    }
    Ok(())
}

fn check_leaf_purpose(
    certificate: &Certificate,
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    let purpose = options.purpose;
    if purpose.requires_ca() && !parse_basic_constraints(certificate)?.is_some_and(|bc| bc.ca) {
        return Err(VerifyError::InvalidPurpose);
    }
    // A TLS end-entity must not be a CA (RFC 5280 basicConstraints on leaves).
    if matches!(purpose, Purpose::SslServer | Purpose::SslClient)
        && parse_basic_constraints(certificate)?.is_some_and(|bc| bc.ca)
    {
        return Err(VerifyError::InvalidNonCa);
    }
    if let Some(usage) = parse_key_usage(certificate)? {
        let rejected = match purpose {
            Purpose::Any => false,
            Purpose::CrlSign => !usage.crl_sign,
            Purpose::SslServer => {
                !usage.digital_signature && !usage.key_encipherment && !usage.key_agreement
            }
            Purpose::SslClient
            | Purpose::CodeSigning
            | Purpose::OcspHelper
            | Purpose::TimeStamping => !usage.digital_signature,
            Purpose::SmimeSign => !usage.digital_signature && !usage.content_commitment,
            Purpose::SmimeEncrypt => {
                !usage.key_encipherment && !usage.key_agreement && !usage.data_encipherment
            }
        };
        if rejected {
            return Err(VerifyError::InvalidPurpose);
        }
    }
    if let Some(required) = purpose.eku_oid() {
        if let Some(eku) = parse_extended_key_usage(certificate)? {
            if !eku.contains(required) {
                return Err(VerifyError::InvalidPurpose);
            }
        }
    }
    Ok(())
}

/// Check a CA certificate's constraints in `chain[index]`.
fn check_ca(
    certificate: &Certificate,
    index: usize,
    chain: &[Certificate],
    strict: bool,
) -> Result<(), VerifyError> {
    let is_anchor = index == chain.len() - 1;
    match parse_basic_constraints(certificate)? {
        Some(constraints) => {
            if !constraints.ca {
                return Err(VerifyError::InvalidCa);
            }
            if let Some(path_len) = constraints.path_len {
                // RFC 5280 6.1.4 (l)-(m): every non-self-issued intermediate CA
                // below this one counts toward `pathLenConstraint`, including
                // v1/v2 intermediates without `basicConstraints`.
                let below = (1..index)
                    .filter(|&below| {
                        let candidate = &chain[below];
                        !candidate.subject().canonical_eq(candidate.issuer())
                    })
                    .count() as u32;
                if below > path_len {
                    return Err(VerifyError::PathLengthExceeded);
                }
            }
        }
        None => {
            // RFC 5280 §6.1.4(k): a non-anchor v1/v2 intermediate that omits
            // basicConstraints is not a CA. v3 certificates always need the
            // extension except a non-strict trust anchor. `x509_strict`
            // rejects every omission, including trust anchors.
            // Non-anchor intermediates of every version must carry
            // basicConstraints (RFC 5280 §6.1.4(k) for v1/v2). Trust anchors
            // may omit it unless `x509_strict` is set.
            if !is_anchor || strict {
                return Err(VerifyError::InvalidCa);
            }
        }
    }
    if let Some(usage) = parse_key_usage(certificate)? {
        if !usage.key_cert_sign {
            return Err(VerifyError::KeyUsageNoCertSign);
        }
    }
    Ok(())
}

fn check_authority_key_identifier(
    issued: &Certificate,
    issuer: &Certificate,
) -> Result<(), VerifyError> {
    let Some(authority) = parse_authority_key_identifier(issued)? else {
        return Ok(());
    };
    if let Some(key_id) = authority.key_identifier {
        if let Some(issuer_key_id) = issuer.tbs().subject_key_identifier() {
            if key_id != issuer_key_id {
                return Err(VerifyError::AuthorityKeyIdentifierMismatch);
            }
        }
    }
    Ok(())
}

/// Apply every name constraint in the chain (RFC 5280 4.2.1.10).
fn check_name_constraints(
    chain: &[Certificate],
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    // Constraints from every CA (including trust anchors and self-issued CAs)
    // apply to certificates below it; per RFC 5280 4.2.1.10 & 6.1.3 (b)-(c),
    // non-leaf self-issued intermediate certificates are exempt from having
    // upper CAs' name constraints checked against their own subject/SANs.
    let mut comparisons = 0usize;
    for constraint_index in 1..chain.len() {
        let ca = &chain[constraint_index];
        let Some(extension) = ca.tbs().extension(oid::OID_NAME_CONSTRAINTS) else {
            continue;
        };
        let constraints = NameConstraints::parse(&extension.value).map_err(VerifyError::Other)?;
        if !constraints.is_supported() {
            return Err(VerifyError::UnsupportedConstraintDistance);
        }
        for (cert_index, certificate) in chain.iter().take(constraint_index).enumerate() {
            if cert_index > 0 && certificate.subject().canonical_eq(certificate.issuer()) {
                continue;
            }
            for name in constrained_names(certificate, cert_index == 0, options.dns_name.is_some())?
            {
                if let Some(excluded) = &constraints.excluded {
                    for subtree in excluded {
                        comparisons += 1;
                        if comparisons > MAX_NAME_CONSTRAINT_CHECKS {
                            return Err(VerifyError::Other(CryptoError::PkiError(
                                crate::error::PkiError::DepthExceeded,
                            )));
                        }
                        if !subtree.same_type(&name) {
                            continue;
                        }
                        if !subtree.is_supported_type() {
                            return Err(VerifyError::UnsupportedConstraintType);
                        }
                        if let GeneralName::IpAddress(ip) = &name {
                            if ip.len() != 4 && ip.len() != 16 {
                                return Err(VerifyError::UnsupportedNameSyntax);
                            }
                        }
                        if subtree.matches_excluded(&name) {
                            return Err(VerifyError::ExcludedViolation);
                        }
                    }
                }
                if let Some(permitted) = &constraints.permitted {
                    let mut any_of_type = false;
                    let mut matched = false;
                    for subtree in permitted {
                        comparisons += 1;
                        if comparisons > MAX_NAME_CONSTRAINT_CHECKS {
                            return Err(VerifyError::Other(CryptoError::PkiError(
                                crate::error::PkiError::DepthExceeded,
                            )));
                        }
                        if !subtree.same_type(&name) {
                            continue;
                        }
                        if !subtree.is_supported_type() {
                            return Err(VerifyError::UnsupportedConstraintType);
                        }
                        if let GeneralName::IpAddress(ip) = &name {
                            if ip.len() != 4 && ip.len() != 16 {
                                return Err(VerifyError::UnsupportedNameSyntax);
                            }
                        }
                        any_of_type = true;
                        if subtree.matches(&name) {
                            matched = true;
                            break;
                        }
                    }
                    if any_of_type && !matched {
                        return Err(VerifyError::PermittedViolation);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Whether a subject Common Name looks like a DNS hostname (used for CN -> DNS
/// name-constraint fallback when the leaf carries no `dNSName` SANs).
fn looks_like_dns_hostname(cn: &str) -> bool {
    let trimmed = cn.strip_suffix('.').unwrap_or(cn);
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed.contains('.')
        || super::matching::parse_ip(trimmed).is_some()
    {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'*')
    })
}

/// Every name a certificate is constrained by: its non-empty subject DN, the
/// subjectAltName entries, any emailAddress attributes in the subject, and
/// (for leaf certificates with no `dNSName` SANs) Common Names eligible for
/// DNS fallback.
fn constrained_names(
    certificate: &Certificate,
    is_leaf: bool,
    checking_dns_name: bool,
) -> Result<Vec<GeneralName>, VerifyError> {
    let mut names = Vec::new();
    if !certificate.subject().rdns.is_empty() {
        names.push(GeneralName::DirectoryName(certificate.subject().clone()));
    }
    let alt_names = parse_subject_alt_names(certificate)?;
    let san_present = alt_names.is_some();
    if let Some(alt_names) = alt_names {
        names.extend(alt_names);
    }
    for rdn in &certificate.subject().rdns {
        for attribute in &rdn.attributes {
            if attribute.oid.matches(oid::OID_AT_EMAIL_ADDRESS) {
                let text = attribute.text().map_err(VerifyError::Other)?;
                names.push(GeneralName::Rfc822Name(text));
            } else if is_leaf
                && !san_present
                && !checking_dns_name
                && attribute.oid.matches(oid::OID_AT_COMMON_NAME)
            {
                let text = attribute.text().map_err(VerifyError::Other)?;
                if looks_like_dns_hostname(&text) {
                    names.push(GeneralName::DnsName(text));
                }
            }
        }
    }
    Ok(names)
}

// ---------------------------------------------------------------------------
// Policy processing (RFC 5280 6.1, bounded against CVE-2023-0464)
// ---------------------------------------------------------------------------

const ANY_POLICY: &[u64] = &[2, 5, 29, 32, 0];

#[derive(Debug, Clone)]
struct PolicyNode {
    valid_policy: ObjectIdentifier,
    /// Top-level (depth-1) policy from which this node descended (`anyPolicy`
    /// while the path has remained unspecialized), used for RFC 5280 §6.1.5(g)
    /// wrap-up intersection with `user-initial-policy-set`.
    root_policy: ObjectIdentifier,
    expected_policy_set: Vec<ObjectIdentifier>,
}

#[derive(Debug, Clone)]
struct PolicyTree {
    nodes: Vec<PolicyNode>,
    total_nodes: usize,
}

impl PolicyTree {
    fn new() -> Self {
        let any = ObjectIdentifier::from_static(ANY_POLICY);
        let nodes = alloc::vec![PolicyNode {
            valid_policy: any.clone(),
            root_policy: any.clone(),
            expected_policy_set: alloc::vec![any],
        }];
        PolicyTree {
            nodes,
            total_nodes: 1,
        }
    }

    fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn charge_budget(&mut self, count: usize) -> Result<(), VerifyError> {
        self.total_nodes = self.total_nodes.saturating_add(count);
        if self.total_nodes > MAX_POLICY_NODES {
            return Err(VerifyError::InvalidPolicyExtension);
        }
        Ok(())
    }

    /// Insert or merge a node at the current level, deduplicating by
    /// `(valid_policy, root_policy)` and enforcing [`MAX_POLICY_NODES`].
    fn push_dedup(
        total_nodes: &mut usize,
        level: &mut Vec<PolicyNode>,
        valid_policy: ObjectIdentifier,
        root_policy: ObjectIdentifier,
        expected: Vec<ObjectIdentifier>,
    ) -> Result<(), VerifyError> {
        if let Some(existing) = level
            .iter_mut()
            .find(|node| node.valid_policy == valid_policy && node.root_policy == root_policy)
        {
            for oid in expected {
                if !existing.expected_policy_set.contains(&oid) {
                    *total_nodes = total_nodes.saturating_add(1);
                    if *total_nodes > MAX_POLICY_NODES {
                        return Err(VerifyError::InvalidPolicyExtension);
                    }
                    existing.expected_policy_set.push(oid);
                }
            }
            return Ok(());
        }
        *total_nodes = total_nodes.saturating_add(1);
        if *total_nodes > MAX_POLICY_NODES {
            return Err(VerifyError::InvalidPolicyExtension);
        }
        level.push(PolicyNode {
            valid_policy,
            root_policy,
            expected_policy_set: expected,
        });
        Ok(())
    }

    /// RFC 5280 6.1.3 (d): process one certificate's policies.
    fn apply_policies(
        &mut self,
        policies: &[ObjectIdentifier],
        any_policy_ok: bool,
    ) -> Result<(), VerifyError> {
        let any = ObjectIdentifier::from_static(ANY_POLICY);
        let mut new_nodes = Vec::new();
        let mut total_nodes = self.total_nodes;
        for parent in &self.nodes {
            for policy in policies {
                if policy.matches(ANY_POLICY) {
                    if !any_policy_ok {
                        continue;
                    }
                    // RFC 5280 6.1.3 (d)(2): for each P-ID in parent's
                    // expected_policy_set, expand a matching child node.
                    for expected in &parent.expected_policy_set {
                        let valid = if expected.matches(ANY_POLICY) {
                            any.clone()
                        } else {
                            expected.clone()
                        };
                        let root = if parent.root_policy.matches(ANY_POLICY) {
                            valid.clone()
                        } else {
                            parent.root_policy.clone()
                        };
                        Self::push_dedup(
                            &mut total_nodes,
                            &mut new_nodes,
                            valid.clone(),
                            root,
                            alloc::vec![valid],
                        )?;
                    }
                    continue;
                }
                let acceptable = parent
                    .expected_policy_set
                    .iter()
                    .any(|expected| expected.matches(ANY_POLICY) || expected == policy);
                if acceptable {
                    let root = if parent.root_policy.matches(ANY_POLICY) {
                        policy.clone()
                    } else {
                        parent.root_policy.clone()
                    };
                    Self::push_dedup(
                        &mut total_nodes,
                        &mut new_nodes,
                        policy.clone(),
                        root,
                        alloc::vec![policy.clone()],
                    )?;
                }
            }
        }
        self.total_nodes = total_nodes;
        self.nodes = new_nodes;
        Ok(())
    }

    /// RFC 5280 6.1.4 (b)(1): apply `policyMappings` when `inhibit_mapping > 0`.
    fn apply_mappings(&mut self, mappings: &PolicyMappings) -> Result<(), VerifyError> {
        // Group distinct subjectDomainPolicy targets by issuerDomainPolicy.
        let mut grouped: Vec<(ObjectIdentifier, Vec<ObjectIdentifier>)> = Vec::new();
        for mapping in &mappings.mappings {
            if let Some((_, subjects)) = grouped
                .iter_mut()
                .find(|(issuer, _)| *issuer == mapping.issuer_domain_policy)
            {
                if !subjects.contains(&mapping.subject_domain_policy) {
                    self.charge_budget(1)?;
                    subjects.push(mapping.subject_domain_policy.clone());
                }
            } else {
                self.charge_budget(1)?;
                grouped.push((
                    mapping.issuer_domain_policy.clone(),
                    alloc::vec![mapping.subject_domain_policy.clone()],
                ));
            }
        }

        let mut additions = Vec::new();
        for (issuer_policy, subject_policies) in grouped {
            let mut matched_exact = false;
            for node in &mut self.nodes {
                if node.valid_policy == issuer_policy {
                    node.expected_policy_set = subject_policies.clone();
                    matched_exact = true;
                }
            }
            if !matched_exact {
                let any_roots: Vec<ObjectIdentifier> = self
                    .nodes
                    .iter()
                    .filter(|node| {
                        node.valid_policy.matches(ANY_POLICY)
                            && node
                                .expected_policy_set
                                .iter()
                                .any(|e| e.matches(ANY_POLICY) || e == &issuer_policy)
                    })
                    .map(|node| {
                        if node.root_policy.matches(ANY_POLICY) {
                            issuer_policy.clone()
                        } else {
                            node.root_policy.clone()
                        }
                    })
                    .collect();
                for root in any_roots {
                    additions.push((issuer_policy.clone(), root, subject_policies.clone()));
                }
            }
        }

        let mut total_nodes = self.total_nodes;
        for (valid_policy, root_policy, expected) in additions {
            Self::push_dedup(
                &mut total_nodes,
                &mut self.nodes,
                valid_policy,
                root_policy,
                expected,
            )?;
        }
        self.total_nodes = total_nodes;
        Ok(())
    }

    /// RFC 5280 6.1.4 (b)(2): when `inhibit_mapping == 0`, delete every node
    /// whose `valid_policy` is an `issuerDomainPolicy` in `policyMappings`.
    fn inhibit_mappings(&mut self, mappings: &PolicyMappings) {
        self.nodes.retain(|node| {
            !mappings
                .mappings
                .iter()
                .any(|mapping| node.valid_policy == mapping.issuer_domain_policy)
        });
    }

    /// RFC 5280 6.1.5 (g): intersect surviving valid policies with
    /// `user-initial-policy-set` at wrap-up.
    fn intersect_initial_policy_set(&mut self, initial_policy_set: &[ObjectIdentifier]) {
        if initial_policy_set.is_empty() || initial_policy_set.iter().any(|p| p.matches(ANY_POLICY))
        {
            return;
        }
        self.nodes.retain(|node| {
            node.root_policy.matches(ANY_POLICY) || initial_policy_set.contains(&node.root_policy)
        });
    }
}

fn check_policies(chain: &[Certificate], options: &VerifyOptions) -> Result<(), VerifyError> {
    // RFC 5280 6.1.3: path validation starts at cert 1 after the trust anchor
    // (`chain.last()` is the trust anchor and is not policy-constrained).
    if chain.len() == 1 {
        return check_policies_single(&chain[0], options);
    }
    let non_anchor = &chain[..chain.len().saturating_sub(1)];
    let n = non_anchor.len() as u32;
    if options.initial_policy_set.len() > MAX_POLICY_NODES {
        return Err(VerifyError::InvalidPolicyExtension);
    }
    let mut tree = Some(PolicyTree::new());
    let mut explicit_policy: u32 = if options.flags.explicit_policy {
        0
    } else {
        n + 1
    };
    let mut inhibit_mapping: u32 = if options.flags.inhibit_map { 0 } else { n + 1 };
    let mut inhibit_any: u32 = if options.flags.inhibit_any_policy {
        0
    } else {
        n + 1
    };

    for (idx, certificate) in non_anchor.iter().rev().enumerate() {
        let is_leaf = idx + 1 == non_anchor.len();
        let is_self_issued = certificate.subject().canonical_eq(certificate.issuer());
        match certificate_policies(certificate)? {
            Some(policies) if !policies.is_empty() => {
                if let Some(tree) = tree.as_mut() {
                    let any_ok = inhibit_any > 0 || (!is_leaf && is_self_issued);
                    tree.apply_policies(&policies, any_ok)?;
                }
            }
            _ => tree = None,
        }

        if let Some(extension) = certificate.tbs().extension(oid::OID_POLICY_MAPPINGS) {
            let mappings = PolicyMappings::parse(&extension.value).map_err(VerifyError::Other)?;
            // RFC 5280 6.1.4 (a): `anyPolicy` is forbidden in `policyMappings`.
            if mappings.mappings.iter().any(|mapping| {
                mapping.issuer_domain_policy.matches(ANY_POLICY)
                    || mapping.subject_domain_policy.matches(ANY_POLICY)
            }) {
                return Err(VerifyError::InvalidPolicyExtension);
            }
            if !is_leaf {
                if let Some(tree) = tree.as_mut() {
                    if inhibit_mapping > 0 {
                        tree.apply_mappings(&mappings)?;
                    } else {
                        tree.inhibit_mappings(&mappings);
                    }
                }
            }
        }

        if !is_leaf {
            // RFC 5280 6.1.4 (h): decrement counters for non-self-issued CAs.
            if !is_self_issued {
                explicit_policy = explicit_policy.saturating_sub(1);
                inhibit_mapping = inhibit_mapping.saturating_sub(1);
                inhibit_any = inhibit_any.saturating_sub(1);
            }
            // RFC 5280 6.1.4 (i)-(j): apply policyConstraints & inhibitAnyPolicy.
            if let Some(extension) = certificate.tbs().extension(oid::OID_POLICY_CONSTRAINTS) {
                let constraints =
                    PolicyConstraints::parse(&extension.value).map_err(VerifyError::Other)?;
                if let Some(skip) = constraints.require_explicit_policy {
                    explicit_policy = explicit_policy.min(skip);
                }
                if let Some(skip) = constraints.inhibit_policy_mapping {
                    inhibit_mapping = inhibit_mapping.min(skip);
                }
            }
            if let Some(extension) = certificate.tbs().extension(oid::OID_INHIBIT_ANY_POLICY) {
                let inhibit =
                    InhibitAnyPolicy::parse(&extension.value).map_err(VerifyError::Other)?;
                inhibit_any = inhibit_any.min(inhibit.skip_certs);
            }
        } else {
            // RFC 5280 6.1.5 (a): do not decrement explicit_policy for a
            // self-issued end-entity certificate.
            if !is_self_issued {
                explicit_policy = explicit_policy.saturating_sub(1);
            }
            if let Some(extension) = certificate.tbs().extension(oid::OID_POLICY_CONSTRAINTS) {
                let constraints =
                    PolicyConstraints::parse(&extension.value).map_err(VerifyError::Other)?;
                if constraints.require_explicit_policy == Some(0) {
                    explicit_policy = 0;
                }
            }
            if let Some(tree) = tree.as_mut() {
                tree.intersect_initial_policy_set(&options.initial_policy_set);
            }
        }

        if explicit_policy == 0 && tree.as_ref().is_none_or(PolicyTree::is_empty) {
            return Err(VerifyError::NoExplicitPolicy);
        }
    }
    if explicit_policy == 0 && tree.as_ref().is_none_or(PolicyTree::is_empty) {
        return Err(VerifyError::NoExplicitPolicy);
    }
    Ok(())
}

fn check_policies_single(
    certificate: &Certificate,
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    let mut tree = Some(PolicyTree::new());
    let mut explicit_policy: u32 = if options.flags.explicit_policy { 0 } else { 1 };
    match certificate_policies(certificate)? {
        Some(policies) if !policies.is_empty() => {
            if let Some(tree) = tree.as_mut() {
                tree.apply_policies(&policies, false)?;
            }
        }
        _ => tree = None,
    }
    let is_self_issued = certificate.subject().canonical_eq(certificate.issuer());
    if !is_self_issued {
        explicit_policy = explicit_policy.saturating_sub(1);
    }
    if let Some(extension) = certificate.tbs().extension(oid::OID_POLICY_CONSTRAINTS) {
        let constraints = PolicyConstraints::parse(&extension.value).map_err(VerifyError::Other)?;
        if constraints.require_explicit_policy == Some(0) {
            explicit_policy = 0;
        }
    }
    if let Some(tree) = tree.as_mut() {
        tree.intersect_initial_policy_set(&options.initial_policy_set);
    }
    if explicit_policy == 0 && tree.as_ref().is_none_or(PolicyTree::is_empty) {
        return Err(VerifyError::NoExplicitPolicy);
    }
    Ok(())
}

fn certificate_policies(
    certificate: &Certificate,
) -> Result<Option<Vec<ObjectIdentifier>>, VerifyError> {
    let Some(extension) = certificate.tbs().extension(oid::OID_CERTIFICATE_POLICIES) else {
        return Ok(None);
    };
    let parsed = CertificatePolicies::parse(&extension.value).map_err(VerifyError::Other)?;
    Ok(Some(parsed.policy_identifiers()))
}

// ---------------------------------------------------------------------------
// Revocation (CRLs and delta CRLs)
// ---------------------------------------------------------------------------

fn crl_extension<'a>(crl: &'a CertificateList, arcs: &[u64]) -> Option<&'a Extension> {
    crl.tbs()
        .extensions
        .iter()
        .find(|extension| extension.oid.matches(arcs))
}

fn crl_number(crl: &CertificateList) -> Option<Vec<u8>> {
    crl_extension(crl, oid::OID_CRL_NUMBER)
        .and_then(|extension| super::extensions::CrlNumber::parse(&extension.value).ok())
        .map(|number| number.number)
}

fn delta_base_number(crl: &CertificateList) -> Result<Option<Vec<u8>>, VerifyError> {
    let Some(extension) = crl_extension(crl, oid::OID_DELTA_CRL_INDICATOR) else {
        return Ok(None);
    };
    Ok(Some(
        DeltaCrlIndicator::parse(&extension.value)
            .map_err(VerifyError::Other)?
            .base_crl_number,
    ))
}

fn is_known_crl_extension(oid: &ObjectIdentifier) -> bool {
    const KNOWN: &[&[u64]] = &[
        oid::OID_CRL_NUMBER,
        oid::OID_DELTA_CRL_INDICATOR,
        oid::OID_ISSUING_DISTRIBUTION_POINT,
        oid::OID_AUTHORITY_KEY_IDENTIFIER,
        oid::OID_FRESHEST_CRL,
        oid::OID_AUTHORITY_INFO_ACCESS,
    ];
    KNOWN.iter().any(|known| oid.matches(known))
}

fn check_crl_critical_extensions(crl: &CertificateList) -> Result<(), VerifyError> {
    for extension in &crl.tbs().extensions {
        if !extension.critical {
            continue;
        }
        if !is_known_crl_extension(&extension.oid) {
            return Err(VerifyError::UnhandledCriticalCrlExtension);
        }
        match extension.parsed() {
            Ok(super::extensions::ParsedExtension::Other) => {
                return Err(VerifyError::UnhandledCriticalCrlExtension);
            }
            Ok(_) => {}
            Err(err) => return Err(VerifyError::Other(err)),
        }
    }
    for entry in &crl.tbs().revoked_certificates {
        for extension in &entry.extensions {
            if !extension.critical {
                continue;
            }
            // certificateIssuer is not processed; a critical one is unhandled.
            let known = extension.oid.matches(oid::OID_REASON_CODE)
                || extension.oid.matches(oid::OID_INVALIDITY_DATE)
                || extension.oid.matches(oid::OID_AUTHORITY_KEY_IDENTIFIER);
            if !known {
                return Err(VerifyError::UnhandledCriticalCrlExtension);
            }
            match extension.parsed() {
                Ok(super::extensions::ParsedExtension::Other) => {
                    return Err(VerifyError::UnhandledCriticalCrlExtension);
                }
                Ok(_) => {}
                Err(err) => return Err(VerifyError::Other(err)),
            }
        }
    }
    Ok(())
}

fn check_crl_time(crl: &CertificateList, now: Option<i64>) -> Result<(), VerifyError> {
    let Some(now) = now else {
        return Ok(());
    };
    if now < crl.tbs().this_update.to_unix() {
        return Err(VerifyError::CrlNotYetValid);
    }
    if let Some(next_update) = crl.tbs().next_update {
        if now > next_update.to_unix() {
            return Err(VerifyError::CrlExpired);
        }
    }
    Ok(())
}

fn issuing_distribution_point(
    crl: &CertificateList,
) -> Result<Option<IssuingDistributionPoint>, VerifyError> {
    let Some(extension) = crl_extension(crl, oid::OID_ISSUING_DISTRIBUTION_POINT) else {
        return Ok(None);
    };
    IssuingDistributionPoint::parse(&extension.value)
        .map(Some)
        .map_err(VerifyError::Other)
}

fn crl_scope_matches(
    certificate: &Certificate,
    idp: Option<&IssuingDistributionPoint>,
) -> Result<bool, VerifyError> {
    let Some(idp) = idp else {
        return Ok(true);
    };
    if idp.only_contains_attribute_certs
        || idp.indirect_crl
        || idp.only_some_reasons.is_some()
        || idp
            .distribution_point
            .as_ref()
            .is_some_and(|dp| dp.full_name.is_none() && dp.relative_name.is_some())
    {
        return Ok(false);
    }
    let is_ca = parse_basic_constraints(certificate)?.is_some_and(|bc| bc.ca);
    if idp.only_contains_user_certs && is_ca {
        return Ok(false);
    }
    if idp.only_contains_ca_certs && !is_ca {
        return Ok(false);
    }
    // When both the certificate and the CRL name distribution points, they
    // must intersect (RFC 5280 6.3.3 (e)-(f)).
    let Some(certificate_points) = certificate
        .tbs()
        .extension(oid::OID_CRL_DISTRIBUTION_POINTS)
    else {
        return Ok(true);
    };
    let crl_names: Vec<&GeneralName> = idp
        .distribution_point
        .as_ref()
        .and_then(|point| point.full_name.as_ref())
        .map(|names| names.iter().collect())
        .unwrap_or_default();
    if crl_names.is_empty() {
        return Ok(true);
    }
    let parsed = super::extensions::CrlDistributionPoints::parse(&certificate_points.value)
        .map_err(VerifyError::Other)?;
    // A distribution point without a name applies to any CRL of the issuer.
    Ok(parsed.points.iter().any(|point| {
        point
            .distribution_point
            .as_ref()
            .and_then(|name| name.full_name.as_ref())
            .is_none_or(|names| names.iter().any(|name| crl_names.contains(&name)))
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrlEntryStatus {
    NotListed,
    Revoked,
    RemovedFromCrl,
}

/// The revocation status of `certificate` in one CRL.
fn crl_entry_status(
    certificate: &Certificate,
    crl: &CertificateList,
) -> Result<CrlEntryStatus, VerifyError> {
    for entry in &crl.tbs().revoked_certificates {
        if entry.serial_number != certificate.serial_number() {
            continue;
        }
        let mut reason = None;
        for extension in &entry.extensions {
            if extension.oid.matches(oid::OID_REASON_CODE) {
                reason = Some(CrlReason::parse(&extension.value).map_err(VerifyError::Other)?);
            }
        }
        return Ok(if reason == Some(CrlReason::RemoveFromCrl) {
            CrlEntryStatus::RemovedFromCrl
        } else {
            CrlEntryStatus::Revoked
        });
    }
    Ok(CrlEntryStatus::NotListed)
}

fn cmp_big_endian_magnitude(left: &[u8], right: &[u8]) -> core::cmp::Ordering {
    fn trim(bytes: &[u8]) -> &[u8] {
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        &bytes[start..]
    }
    let a = trim(left);
    let b = trim(right);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn check_certificate_revocation(
    certificate: &Certificate,
    issuer: &Certificate,
    crls: &[&CertificateList],
    now: Option<i64>,
) -> Result<(), VerifyError> {
    let issuer_crls: Vec<&CertificateList> = crls
        .iter()
        .copied()
        .filter(|crl| crl.tbs().issuer.canonical_eq(certificate.issuer()))
        .collect();
    if issuer_crls.is_empty() {
        return Err(VerifyError::UnableToGetCrl);
    }
    // RFC 5280 6.3.3 (f): verify the CRL issuer's keyUsage permits cRLSign.
    if let Some(usage) = parse_key_usage(issuer)? {
        if !usage.crl_sign {
            return Err(VerifyError::KeyUsageNoCrlSign);
        }
    }
    let mut full = Vec::new();
    let mut deltas = Vec::new();
    for crl in &issuer_crls {
        if delta_base_number(crl)?.is_some() {
            deltas.push(*crl);
        } else {
            full.push(*crl);
        }
    }
    if full.is_empty() {
        return Err(VerifyError::UnableToGetCrl);
    }
    // Sort full CRLs newest-first by (crlNumber, thisUpdate) so a fresher
    // valid CRL takes precedence over an older/stale CRL in the store.
    full.sort_by(|a, b| {
        let na = crl_number(a).unwrap_or_default();
        let nb = crl_number(b).unwrap_or_default();
        cmp_big_endian_magnitude(&nb, &na).then_with(|| {
            b.tbs()
                .this_update
                .to_unix()
                .cmp(&a.tbs().this_update.to_unix())
        })
    });
    deltas.sort_by(|a, b| {
        let na = crl_number(a).unwrap_or_default();
        let nb = crl_number(b).unwrap_or_default();
        cmp_big_endian_magnitude(&na, &nb)
    });
    let mut scope_mismatch = false;
    let mut last_err: Option<VerifyError> = None;
    for crl in &full {
        let idp = issuing_distribution_point(crl)?;
        if !crl_scope_matches(certificate, idp.as_ref())? {
            scope_mismatch = true;
            continue;
        }
        check_crl_critical_extensions(crl)?;
        match crl.verify_signature(issuer.public_key()) {
            Ok(()) => {}
            Err(CryptoError::AuthenticationFailed) => {
                last_err.get_or_insert(VerifyError::CrlSignatureFailure);
                continue;
            }
            Err(err) => return Err(VerifyError::Other(err)),
        }
        if let Err(err) = check_crl_time(crl, now) {
            last_err.get_or_insert(err);
            continue;
        }
        let mut revoked = matches!(crl_entry_status(certificate, crl)?, CrlEntryStatus::Revoked);

        // Apply matching delta CRLs per RFC 5280 §5.2.4(b)-(c) before
        // returning `CertificateRevoked`, so `removeFromCRL` entries undo a
        // certificate-hold revocation in the base CRL.
        if let Some(number) = crl_number(crl) {
            for delta in &deltas {
                let Some(delta_base) = delta_base_number(delta)? else {
                    continue;
                };
                let Some(delta_num) = crl_number(delta) else {
                    continue;
                };
                if cmp_big_endian_magnitude(&delta_base, &number) == core::cmp::Ordering::Greater
                    || cmp_big_endian_magnitude(&delta_num, &number) != core::cmp::Ordering::Greater
                {
                    continue;
                }
                let delta_idp = issuing_distribution_point(delta)?;
                if idp != delta_idp {
                    continue;
                }
                if !crl_scope_matches(certificate, delta_idp.as_ref())? {
                    continue;
                }
                check_crl_critical_extensions(delta)?;
                match delta.verify_signature(issuer.public_key()) {
                    Ok(()) => {}
                    Err(CryptoError::AuthenticationFailed) => {
                        return Err(VerifyError::CrlSignatureFailure);
                    }
                    Err(err) => return Err(VerifyError::Other(err)),
                }
                check_crl_time(delta, now)?;
                match crl_entry_status(certificate, delta)? {
                    CrlEntryStatus::Revoked => revoked = true,
                    CrlEntryStatus::RemovedFromCrl => revoked = false,
                    CrlEntryStatus::NotListed => {}
                }
            }
        }
        if revoked {
            return Err(VerifyError::CertificateRevoked);
        }
        return Ok(());
    }
    Err(if let Some(err) = last_err {
        err
    } else if scope_mismatch {
        VerifyError::DifferentCrlScope
    } else {
        VerifyError::UnableToGetCrl
    })
}

fn check_revocation(
    store: &Store,
    chain: &[Certificate],
    now: Option<i64>,
    options: &VerifyOptions,
) -> Result<(), VerifyError> {
    if !options.flags.crl_check && !options.flags.crl_check_all {
        return Ok(());
    }
    let crls: Vec<&CertificateList> = store
        .crls()
        .iter()
        .chain(options.untrusted_crls.iter())
        .collect();
    let last = chain.len() - 1;
    for index in 0..last {
        if index > 0 && !options.flags.crl_check_all {
            break;
        }
        check_certificate_revocation(&chain[index], &chain[index + 1], &crls, now)?;
    }
    Ok(())
}
