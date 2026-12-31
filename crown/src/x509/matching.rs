//! Certificate name matching: the `X509_check_host`, `X509_check_email` and
//! `X509_check_ip` equivalents.
//!
//! The checks follow OpenSSL's default behavior:
//!
//! - `check_host` matches `subjectAltName` `dNSName` entries (case
//!   insensitive, trailing dots ignored, wildcards only in the leftmost
//!   label). Subject common names are used only when the certificate has no
//!   `subjectAltName` extension at all. A SAN of any other type, or a SAN
//!   that fails to parse, disables the common-name fallback.
//! - `check_email` matches `subjectAltName` `rfc822Name` entries, falling
//!   back to the subject `emailAddress` attributes.
//! - `check_ip` matches `subjectAltName` `iPAddress` entries exactly.
//!   IPv4-mapped IPv6 addresses are not treated as the plain IPv4 form
//!   (RFC 5280 / WebPKI). There is no subject fallback for IP addresses.
//!
//! ```
//! use crown::x509::Certificate;
//!
//! # let pem = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pki/matching_san.pem"));
//! let certificate = Certificate::from_pem(pem)?;
//! assert!(certificate.check_host("www.crown.example"));
//! assert!(!certificate.check_host("crown.example"));
//! # Ok::<(), crown::error::CryptoError>(())
//! ```

use alloc::string::String;
use alloc::vec::Vec;

use super::cert::Certificate;
use super::extensions::GeneralName;

impl Certificate {
    /// Whether this certificate is valid for `host`
    /// (OpenSSL's `X509_check_host`).
    #[must_use]
    pub fn check_host(&self, host: &str) -> bool {
        self.check_host_inner(host, false, true)
    }

    /// Strict RFC 6125 hostname check: only a bare leftmost `*` wildcard
    /// covering at least two trailing labels (`*.example.com`) is accepted;
    /// all partial wildcards are rejected.
    #[must_use]
    pub fn check_host_strict(&self, host: &str) -> bool {
        self.check_host_inner(host, true, true)
    }

    /// WebPKI hostname check: strict wildcards and no subject CN fallback,
    /// even when the certificate has no SAN.
    #[must_use]
    pub fn check_host_web_pki(&self, host: &str) -> bool {
        self.check_host_inner(host, true, false)
    }

    fn check_host_inner(&self, host: &str, strict_wildcard: bool, allow_cn_fallback: bool) -> bool {
        let Some(host) = normalize_dns_reference(host) else {
            return false;
        };
        match parsed_subject_alt_names(self) {
            // A present SAN — even one with only IP/email/URI names, or one
            // that does not parse — must not fall back to the subject CN.
            Err(()) => false,
            Ok(Some(names)) => names.iter().any(|name| match name {
                GeneralName::DnsName(pattern) => dns_matches(pattern, &host, strict_wildcard),
                _ => false,
            }),
            Ok(None) if allow_cn_fallback => self
                .common_names()
                .iter()
                .any(|name| dns_matches(name, &host, strict_wildcard)),
            Ok(None) => false,
        }
    }

    /// Whether this certificate is valid for `email`
    /// (OpenSSL's `X509_check_email`).
    ///
    /// The local part of the address is compared case-sensitively, the
    /// domain case-insensitively (matching OpenSSL).
    #[must_use]
    pub fn check_email(&self, email: &str) -> bool {
        let email = email.strip_suffix('.').unwrap_or(email);
        if email.is_empty() || email.ends_with('.') {
            return false;
        }
        let mut san_emails = 0;
        if let Some(names) = self.tbs().subject_alt_names() {
            for name in &names {
                if let GeneralName::Rfc822Name(pattern) = name {
                    san_emails += 1;
                    if email_matches(pattern, email) {
                        return true;
                    }
                }
            }
        }
        if san_emails > 0 {
            return false;
        }
        self.email_addresses()
            .iter()
            .any(|pattern| email_matches(pattern, email))
    }

    /// Whether this certificate is valid for the raw IP address `ip` (4 or 16
    /// bytes; OpenSSL's `X509_check_ip`).
    #[must_use]
    pub fn check_ip(&self, ip: &[u8]) -> bool {
        let Some(names) = self.tbs().subject_alt_names() else {
            return false;
        };
        names.iter().any(|name| match name {
            GeneralName::IpAddress(address) => address_equal(address, ip),
            _ => false,
        })
    }

    /// [`Self::check_ip`] for a textual IPv4 or IPv6 address
    /// (OpenSSL's `X509_check_ip_asc`).
    #[must_use]
    pub fn check_ip_asc(&self, ip: &str) -> bool {
        match parse_ip(ip) {
            Some(bytes) => self.check_ip(&bytes),
            None => false,
        }
    }

    /// Every subject common name, decoded as text.
    fn common_names(&self) -> Vec<String> {
        self.tbs()
            .subject
            .get_all(crate::asn1::oid::OID_AT_COMMON_NAME)
            .iter()
            .filter_map(|attribute| attribute.text().ok())
            .collect()
    }

    /// Every subject `emailAddress`, decoded as text.
    fn email_addresses(&self) -> Vec<String> {
        self.tbs()
            .subject
            .get_all(crate::asn1::oid::OID_AT_EMAIL_ADDRESS)
            .iter()
            .filter_map(|attribute| attribute.text().ok())
            .collect()
    }
}

fn parsed_subject_alt_names(certificate: &Certificate) -> Result<Option<Vec<GeneralName>>, ()> {
    use super::extensions::ParsedExtension;
    let Some(extension) = certificate
        .tbs()
        .extension(crate::asn1::oid::OID_SUBJECT_ALT_NAME)
    else {
        return Ok(None);
    };
    match extension.parsed() {
        Ok(ParsedExtension::SubjectAltName(names)) => Ok(Some(names)),
        _ => Err(()),
    }
}

/// Strip at most one trailing dot, validate label structure, and lowercase a
/// reference hostname. Multiple trailing dots (`example.com..`), leading dots,
/// empty labels, and whitespace/control characters are rejected.
fn normalize_dns_reference(name: &str) -> Option<String> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return None;
    }
    if trimmed.len() > 253 {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Normalize a presented DNS pattern (rejecting multiple trailing dots,
/// leading dots, and empty labels).
fn normalize_dns_pattern(name: &str) -> Option<String> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return None;
    }
    if trimmed.len() > 253 {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'*')
        {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Email address equality: the local part is case-sensitive, the domain is
/// not. Patterns without an `@` fall back to a case-insensitive comparison.
fn email_matches(pattern: &str, email: &str) -> bool {
    match (pattern.rsplit_once('@'), email.rsplit_once('@')) {
        (Some((pattern_local, pattern_domain)), Some((email_local, email_domain))) => {
            pattern_local == email_local && pattern_domain.eq_ignore_ascii_case(email_domain)
        }
        _ => pattern.eq_ignore_ascii_case(email),
    }
}

/// RFC 6125 / OpenSSL-style matching of a dNSName `pattern` against the
/// normalized reference `host`.
///
/// Rejects bare `*`, single-label public-suffix wildcards (`*.com`), multiple
/// trailing dots, `xn--` punycode wildcards, wildcards outside the leftmost
/// label, and partial wildcards with a trailing suffix (`f*o.example.com`).
/// When `strict_wildcard` is true, all partial wildcards are rejected so only
/// a bare leftmost `*` label (`*.example.com`) is permitted.
fn dns_matches(pattern: &str, host: &str, strict_wildcard: bool) -> bool {
    let Some(pattern) = normalize_dns_pattern(pattern) else {
        return false;
    };
    let Some((pattern_label, pattern_rest)) = pattern.split_once('.') else {
        // Single-label patterns (including bare `*`) never permit wildcards.
        return !pattern.contains('*') && pattern == host;
    };
    if !pattern_label.contains('*') {
        if pattern.contains('*') {
            // Wildcards outside the leftmost label never match.
            return false;
        }
        return pattern == host;
    }
    // Wildcards in the remainder or single-label public-suffix wildcards (`*.com`)
    // are rejected: at least two labels must follow the wildcard label.
    if pattern_rest.contains('*') || !pattern_rest.contains('.') {
        return false;
    }
    // Reject punycode (`xn--`) wildcard labels (RFC 6125 §6.4.3).
    if pattern_label.starts_with("xn--") || pattern_label.contains("xn--") {
        return false;
    }
    // The pattern has subdomains; the reference must too, with an exact
    // remainder and a wildcard leftmost label.
    let Some((host_label, host_rest)) = host.split_once('.') else {
        return false;
    };
    if pattern_rest != host_rest {
        return false;
    }
    if strict_wildcard {
        return pattern_label == "*" && !host_label.is_empty();
    }
    if pattern_label != "*" && host_label.starts_with("xn--") {
        return false;
    }
    wildcard_matches(pattern_label, host_label)
}

/// Glob matching within a single leftmost label: allows bare `*` or a prefix
/// wildcard (`www*`, matching OpenSSL's `matching_partial` fixture), while
/// rejecting mid-label (`f*o`), suffix (`*o`), and multi-star wildcards.
fn wildcard_matches(pattern: &str, label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    let Some(star) = pattern.find('*') else {
        return pattern == label;
    };
    if pattern[star + 1..].contains('*') {
        // Multiple stars are degenerate; reject instead of approximating.
        return false;
    }
    let (prefix, suffix) = (&pattern[..star], &pattern[star + 1..]);
    // Reject partial wildcards with non-empty suffix (`f*o`, `*o`).
    if !suffix.is_empty() {
        return false;
    }
    label.len() >= prefix.len() && label.starts_with(prefix)
}

/// Exact IP equality. IPv4 and IPv4-mapped IPv6 are distinct names
/// (RFC 5280 / WebPKI / Go `crypto/x509`).
fn address_equal(left: &[u8], right: &[u8]) -> bool {
    left == right
}

/// Parse a textual IPv4 or IPv6 address into its 4- or 16-byte form.
pub fn parse_ip(text: &str) -> Option<Vec<u8>> {
    if text.contains(':') {
        parse_ipv6(text).map(Vec::from)
    } else {
        parse_ipv4(text).map(Vec::from)
    }
}

fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    if text.starts_with('+') {
        return None;
    }
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for byte in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || part.starts_with('+') || part.starts_with('-') {
            return None;
        }
        // Reject leading zeros (`01.02.03.04`) so a textual name cannot
        // collapse onto a different octet string.
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *byte = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_ipv6(text: &str) -> Option<[u8; 16]> {
    if text.starts_with('+') || text.contains('+') {
        return None;
    }
    let text = if text.starts_with('[') {
        let inner = text.strip_prefix('[')?.strip_suffix(']')?;
        if inner.contains('[') || inner.contains(']') {
            return None;
        }
        inner
    } else if text.contains('[') || text.contains(']') {
        return None;
    } else {
        text
    };
    let compressed = text.contains("::");
    if text.matches("::").count() > 1 {
        return None;
    }
    let (head, tail) = match text.split_once("::") {
        Some((head, tail)) => (head, Some(tail)),
        None => (text, None),
    };
    let head = parse_ipv6_groups(head)?;
    let tail = match tail {
        Some(tail) => parse_ipv6_groups(tail)?,
        None => Vec::new(),
    };
    let zeros = 8usize.checked_sub(head.len() + tail.len())?;
    // `::` must stand for at least one group; an uncompressed address must
    // spell out all eight.
    if compressed && zeros == 0 {
        return None;
    }
    if !compressed && zeros != 0 {
        return None;
    }
    let mut groups = Vec::with_capacity(8);
    groups.extend(head);
    groups.extend(core::iter::repeat_n(0u16, zeros));
    groups.extend(tail);
    let mut out = [0u8; 16];
    for (index, group) in groups.iter().enumerate() {
        out[index * 2] = (group >> 8) as u8;
        out[index * 2 + 1] = (group & 0xff) as u8;
    }
    Some(out)
}

/// One side of a `::` split: colon-separated hex groups with an optional
/// trailing IPv4 address.
fn parse_ipv6_groups(side: &str) -> Option<Vec<u16>> {
    if side.is_empty() {
        return Some(Vec::new());
    }
    let mut parts: Vec<&str> = side.split(':').collect();
    let mut ipv4_tail = None;
    if let Some(last) = parts.last() {
        if last.contains('.') {
            let address = parse_ipv4(last)?;
            ipv4_tail = Some([
                (u16::from(address[0]) << 8) | u16::from(address[1]),
                (u16::from(address[2]) << 8) | u16::from(address[3]),
            ]);
            parts.pop();
        }
    }
    let mut groups = Vec::new();
    for part in parts {
        if part.is_empty() || part.len() > 4 {
            return None;
        }
        groups.push(u16::from_str_radix(part, 16).ok()?);
    }
    if let Some(tail) = ipv4_tail {
        groups.extend_from_slice(&tail);
    }
    Some(groups)
}
