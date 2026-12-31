//! OS root store loading and platform certificate verification, modeled after
//! Go's `crypto/x509` (`root.go`, `root_linux.go`, `root_bsd.go`,
//! `root_solaris.go`, `root_darwin.go`, and `root_windows.go`).

use std::ffi::OsStr;
use std::fs::{self, DirEntry};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use crate::error::{CryptoError, CryptoResult};

use super::verify::Store;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
use super::verify::{post_check_system_chain, system_time, Purpose, VerifyOptions};
#[cfg(any(test, target_os = "macos", target_os = "ios", target_os = "windows"))]
use super::{cert::Certificate, verify::VerifyError};
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
use alloc::vec::Vec;

const CERT_FILE_ENV: &str = "SSL_CERT_FILE";
const CERT_DIR_ENV: &str = "SSL_CERT_DIR";

static SYSTEM_ROOTS: OnceLock<CryptoResult<Store>> = OnceLock::new();

/// Return a copy of the cached system certificate store, mirroring Go's
/// `x509.SystemCertPool`.
pub(crate) fn system_store() -> CryptoResult<Store> {
    SYSTEM_ROOTS.get_or_init(load_system_roots).clone()
}

fn non_empty_env(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|val| !val.is_empty())
}

fn load_system_roots() -> CryptoResult<Store> {
    let cert_file = non_empty_env(CERT_FILE_ENV);
    let cert_dir = non_empty_env(CERT_DIR_ENV);

    // Go 1.27 (`root.go`): on macOS, iOS, and Windows, certificate verification
    // delegates to the OS platform verifier APIs unless `SSL_CERT_FILE` or
    // `SSL_CERT_DIR` is explicitly set to override the platform roots.
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
    if cert_file.is_none() && cert_dir.is_none() {
        return Ok(Store::new_system_pool());
    }

    load_on_disk_roots(cert_file.as_deref(), cert_dir.as_deref())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const CERT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // Debian/Ubuntu/Gentoo etc.
    "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora/RHEL 6
    "/etc/ssl/ca-bundle.pem",             // OpenSUSE
    "/etc/pki/tls/cacert.pem",            // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS/RHEL 7+
    "/etc/ssl/cert.pem",                  // Alpine Linux
];

#[cfg(target_os = "linux")]
const CERT_DIRECTORIES: &[&str] = &[
    "/etc/ssl/certs",     // SLES10/SLES11, Debian/Ubuntu hashed dir
    "/etc/pki/tls/certs", // Fedora/RHEL
];

#[cfg(target_os = "android")]
const CERT_DIRECTORIES: &[&str] = &[
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/apex/com.android.conscrypt/cacerts", // Android 14+ updatable system roots
    "/system/etc/security/cacerts",        // Android system roots
];

#[cfg(any(
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const CERT_FILES: &[&str] = &[
    "/usr/local/etc/ssl/cert.pem",            // FreeBSD
    "/etc/ssl/cert.pem",                      // OpenBSD
    "/usr/local/share/certs/ca-root-nss.crt", // DragonFly
    "/etc/openssl/certs/ca-certificates.crt", // NetBSD
];

#[cfg(any(
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const CERT_DIRECTORIES: &[&str] = &[
    "/etc/ssl/certs",         // FreeBSD 12.2+
    "/usr/local/share/certs", // FreeBSD
    "/etc/openssl/certs",     // NetBSD
];

#[cfg(any(target_os = "solaris", target_os = "illumos"))]
const CERT_FILES: &[&str] = &[
    "/etc/certs/ca-certificates.crt",     // Solaris 11.2+
    "/etc/ssl/certs/ca-certificates.crt", // Joyent SmartOS
    "/etc/ssl/cacert.pem",                // OmniOS
];

#[cfg(any(target_os = "solaris", target_os = "illumos"))]
const CERT_DIRECTORIES: &[&str] = &["/etc/certs/CA"];

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "solaris",
    target_os = "illumos"
)))]
const CERT_FILES: &[&str] = &[];

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "solaris",
    target_os = "illumos"
)))]
const CERT_DIRECTORIES: &[&str] = &[];

pub(crate) fn load_on_disk_roots(
    cert_file: Option<&OsStr>,
    cert_dir: Option<&OsStr>,
) -> CryptoResult<Store> {
    let mut roots = Store::new();
    let mut first_err: Option<ErrorKind> = None;

    let file_candidates: alloc::vec::Vec<PathBuf> = match cert_file {
        Some(path) if !path.is_empty() => alloc::vec![PathBuf::from(path)],
        _ => CERT_FILES.iter().map(PathBuf::from).collect(),
    };

    for file in &file_candidates {
        match fs::read(file) {
            Ok(data) => {
                let _ = roots.append_certs_from_pem(&data);
                break;
            }
            Err(err) => {
                if first_err.is_none() && err.kind() != ErrorKind::NotFound {
                    first_err = Some(err.kind());
                }
            }
        }
    }

    let dir_candidates: alloc::vec::Vec<PathBuf> = match cert_dir {
        Some(paths) if !paths.is_empty() => std::env::split_paths(paths)
            .filter(|p| !p.as_os_str().is_empty())
            .collect(),
        _ => system_cert_directories(),
    };

    #[cfg(target_os = "android")]
    let removed = android_removed_certs();

    for directory in &dir_candidates {
        let entries = match read_unique_directory_entries(directory) {
            Ok(entries) => entries,
            Err(err) => {
                if first_err.is_none() && err.kind() != ErrorKind::NotFound {
                    first_err = Some(err.kind());
                }
                continue;
            }
        };
        for path in entries {
            if let Ok(data) = fs::read(&path) {
                #[cfg(target_os = "android")]
                if android_cert_removed(&path, &data, &removed) {
                    continue;
                }
                let added_pem = roots.append_certs_from_pem(&data);
                #[cfg(target_os = "android")]
                if !added_pem {
                    if let Ok(cert) = super::cert::Certificate::parse(&data) {
                        roots.add_trusted_certificate_dedup(cert);
                    }
                }
                #[cfg(not(target_os = "android"))]
                let _ = added_pem;
            }
        }
    }

    if !roots.trusted_certificates().is_empty() || first_err.is_none() {
        return Ok(roots);
    }

    Err(CryptoError::PkiError(
        crate::error::PkiError::SystemRootsUnavailable,
    ))
}

fn system_cert_directories() -> alloc::vec::Vec<PathBuf> {
    #[cfg(target_os = "android")]
    {
        let mut dirs: alloc::vec::Vec<PathBuf> = CERT_DIRECTORIES
            .iter()
            .copied()
            .filter(|dir| {
                *dir != "/apex/com.android.conscrypt/cacerts"
                    && *dir != "/system/etc/security/cacerts"
            })
            .map(PathBuf::from)
            .collect();
        let apex = PathBuf::from("/apex/com.android.conscrypt/cacerts");
        if fs::read_dir(&apex).is_ok() {
            // Android 14+ updatable roots. Do not also load the legacy system
            // store, which can resurrect roots the APEX image removed.
            dirs.push(apex);
        } else {
            dirs.push(PathBuf::from("/system/etc/security/cacerts"));
        }
        dirs
    }
    #[cfg(not(target_os = "android"))]
    {
        CERT_DIRECTORIES.iter().map(PathBuf::from).collect()
    }
}

#[cfg(target_os = "android")]
fn android_removed_certs() -> (
    std::collections::HashSet<std::ffi::OsString>,
    alloc::vec::Vec<alloc::vec::Vec<u8>>,
) {
    let mut names = std::collections::HashSet::new();
    let mut ders = alloc::vec::Vec::new();
    let dir = Path::new("/data/misc/user/0/cacerts-removed");
    let Ok(entries) = read_unique_directory_entries(dir) else {
        return (names, ders);
    };
    for path in entries {
        if let Some(name) = path.file_name() {
            names.insert(name.to_os_string());
        }
        if let Ok(data) = fs::read(&path) {
            ders.push(data);
        }
    }
    (names, ders)
}

#[cfg(target_os = "android")]
fn android_cert_removed(
    path: &Path,
    data: &[u8],
    removed: &(
        std::collections::HashSet<std::ffi::OsString>,
        alloc::vec::Vec<alloc::vec::Vec<u8>>,
    ),
) -> bool {
    let (names, ders) = removed;
    let in_system_store = path.starts_with("/apex/com.android.conscrypt/cacerts")
        || path.starts_with("/system/etc/security/cacerts");
    if in_system_store && path.file_name().is_some_and(|name| names.contains(name)) {
        return true;
    }
    ders.iter().any(|der| der.as_slice() == data)
}

/// Mirror Go's `readUniqueDirectoryEntries`: omit symlinks whose target points
/// within the same directory (such as OpenSSL `c_rehash` `<hash>.0 -> cert.pem`
/// links) so certificates are not read and parsed twice.
fn read_unique_directory_entries(dir: &Path) -> std::io::Result<alloc::vec::Vec<PathBuf>> {
    let read_dir = fs::read_dir(dir)?;
    let mut paths = alloc::vec::Vec::new();
    for entry in read_dir {
        let entry = entry?;
        if !is_same_dir_symlink(&entry) {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

fn is_same_dir_symlink(entry: &DirEntry) -> bool {
    let Ok(ft) = entry.file_type() else {
        return false;
    };
    if !ft.is_symlink() {
        return false;
    }
    let Ok(target) = fs::read_link(entry.path()) else {
        return false;
    };
    let mut components = target.components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

/// Disambiguate `NotYetValid` vs `Expired` when an OS platform verifier reports
/// a generic time-validity error (`errSecCertificateExpired` or
/// `CERT_TRUST_IS_NOT_TIME_VALID`).
#[cfg(any(test, target_os = "macos", target_os = "ios", target_os = "windows"))]
pub(crate) fn is_chain_not_yet_valid<'a>(
    leaf: &'a Certificate,
    extra_certs: impl IntoIterator<Item = &'a Certificate>,
    now: Option<i64>,
) -> bool {
    let Some(t) = now else {
        return false;
    };
    if t < leaf.validity().not_before.to_unix() {
        return true;
    }
    if t > leaf.validity().not_after.to_unix() {
        return false;
    }
    extra_certs
        .into_iter()
        .any(|cert| t < cert.validity().not_before.to_unix())
}

#[cfg(any(test, target_os = "macos", target_os = "ios"))]
pub(crate) fn map_darwin_error(
    code: isize,
    leaf: &Certificate,
    untrusted: &[Certificate],
    now: Option<i64>,
) -> VerifyError {
    // Apple Security.framework `SecBase.h` error codes.
    const ERR_SEC_APPLE_SIGNATURE_MISMATCH: isize = -67591;
    const ERR_SEC_UNKNOWN_CRITICAL_EXTENSION_FLAG: isize = -67603;
    const ERR_SEC_NO_BASIC_CONSTRAINTS: isize = -67604;
    const ERR_SEC_NO_BASIC_CONSTRAINTS_CA: isize = -67605;
    const ERR_SEC_INVALID_KEY_USAGE_FOR_POLICY: isize = -67608;
    const ERR_SEC_INVALID_EXTENDED_KEY_USAGE: isize = -67609;
    const ERR_SEC_PATH_LENGTH_CONSTRAINT_EXCEEDED: isize = -67611;
    const ERR_SEC_CRL_EXPIRED: isize = -67613;
    const ERR_SEC_CRL_NOT_VALID_YET: isize = -67614;
    const ERR_SEC_UNKNOWN_CERT_EXTENSION: isize = -67618;
    const ERR_SEC_SMIME_BAD_EXTENDED_KEY_USAGE: isize = -67624;
    const ERR_SEC_SMIME_BAD_KEY_USAGE: isize = -67625;
    const ERR_SEC_SSL_BAD_EXTENDED_KEY_USAGE: isize = -67629;
    const ERR_SEC_TRUST_SETTING_DENY: isize = -67654;
    const ERR_SEC_VERIFY_FAILED: isize = -67808;
    const ERR_SEC_CERTIFICATE_EXPIRED: isize = -67818;
    const ERR_SEC_CERTIFICATE_NOT_VALID_YET: isize = -67819;
    const ERR_SEC_CERTIFICATE_REVOKED: isize = -67820;
    const ERR_SEC_CERTIFICATE_SUSPENDED: isize = -67821;
    const ERR_SEC_CERTIFICATE_POLICY_NOT_ALLOWED: isize = -67899;
    const ERR_SEC_CERTIFICATE_NAME_NOT_ALLOWED: isize = -67900;
    const ERR_SEC_CERTIFICATE_VALIDITY_PERIOD_TOO_LONG: isize = -67901;
    const ERR_SEC_CERTIFICATE_IS_CA: isize = -67902;
    const ERR_SEC_NOT_TRUSTED: isize = -67843;
    const ERR_SEC_INVALID_KEY_SIZE: isize = -67844;

    match code {
        ERR_SEC_CERTIFICATE_EXPIRED => {
            if is_chain_not_yet_valid(leaf, untrusted, now) {
                VerifyError::CertificateNotYetValid
            } else {
                VerifyError::CertificateExpired
            }
        }
        ERR_SEC_CERTIFICATE_NOT_VALID_YET => VerifyError::CertificateNotYetValid,
        ERR_SEC_CERTIFICATE_REVOKED | ERR_SEC_CERTIFICATE_SUSPENDED => {
            VerifyError::CertificateRevoked
        }
        ERR_SEC_TRUST_SETTING_DENY | ERR_SEC_NOT_TRUSTED => VerifyError::CertificateUntrusted,
        ERR_SEC_INVALID_KEY_SIZE => VerifyError::CertificateSignatureFailure,
        ERR_SEC_CERTIFICATE_VALIDITY_PERIOD_TOO_LONG => VerifyError::CertificateExpired,
        ERR_SEC_APPLE_SIGNATURE_MISMATCH | ERR_SEC_VERIFY_FAILED => {
            VerifyError::CertificateSignatureFailure
        }
        ERR_SEC_INVALID_KEY_USAGE_FOR_POLICY
        | ERR_SEC_INVALID_EXTENDED_KEY_USAGE
        | ERR_SEC_SMIME_BAD_EXTENDED_KEY_USAGE
        | ERR_SEC_SMIME_BAD_KEY_USAGE
        | ERR_SEC_SSL_BAD_EXTENDED_KEY_USAGE
        | ERR_SEC_CERTIFICATE_IS_CA => VerifyError::InvalidPurpose,
        ERR_SEC_UNKNOWN_CRITICAL_EXTENSION_FLAG | ERR_SEC_UNKNOWN_CERT_EXTENSION => {
            VerifyError::UnhandledCriticalExtension
        }
        ERR_SEC_NO_BASIC_CONSTRAINTS | ERR_SEC_NO_BASIC_CONSTRAINTS_CA => VerifyError::InvalidCa,
        ERR_SEC_PATH_LENGTH_CONSTRAINT_EXCEEDED => VerifyError::PathLengthExceeded,
        ERR_SEC_CRL_EXPIRED => VerifyError::CrlExpired,
        ERR_SEC_CRL_NOT_VALID_YET => VerifyError::CrlNotYetValid,
        ERR_SEC_CERTIFICATE_POLICY_NOT_ALLOWED => VerifyError::InvalidPolicyExtension,
        ERR_SEC_CERTIFICATE_NAME_NOT_ALLOWED => VerifyError::ExcludedViolation,
        _ => VerifyError::UnableToGetIssuerCertificateLocally,
    }
}

#[cfg(any(test, target_os = "windows"))]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Filetime {
    pub(crate) low_date_time: u32,
    pub(crate) high_date_time: u32,
}

#[cfg(any(test, target_os = "windows"))]
pub(crate) fn unix_secs_to_filetime(unix_secs: i64) -> Filetime {
    // 100-ns intervals between 1601-01-01 and 1970-01-01 UTC.
    const WINDOWS_EPOCH_TICKS: i128 = 116_444_736_000_000_000;

    let ticks = (unix_secs as i128)
        .saturating_mul(10_000_000)
        .saturating_add(WINDOWS_EPOCH_TICKS)
        .clamp(0, u64::MAX as i128) as u64;
    Filetime {
        low_date_time: (ticks & 0xffff_ffff) as u32,
        high_date_time: ((ticks >> 32) & 0xffff_ffff) as u32,
    }
}

#[cfg(any(test, target_os = "windows"))]
pub(crate) fn map_windows_trust_status<'a>(
    status: u32,
    leaf: &'a Certificate,
    extra_certs: impl IntoIterator<Item = &'a Certificate>,
    now: Option<i64>,
) -> Result<(), VerifyError> {
    const CERT_TRUST_NO_ERROR: u32 = 0x0000_0000;
    const CERT_TRUST_IS_NOT_TIME_VALID: u32 = 0x0000_0001;
    const CERT_TRUST_IS_REVOKED: u32 = 0x0000_0004;
    const CERT_TRUST_IS_NOT_SIGNATURE_VALID: u32 = 0x0000_0008;
    const CERT_TRUST_IS_NOT_VALID_FOR_USAGE: u32 = 0x0000_0010;
    const CERT_TRUST_IS_UNTRUSTED_ROOT: u32 = 0x0000_0020;
    const CERT_TRUST_INVALID_EXTENSION: u32 = 0x0000_0100;
    const CERT_TRUST_INVALID_POLICY_CONSTRAINTS: u32 = 0x0000_0200;
    const CERT_TRUST_INVALID_BASIC_CONSTRAINTS: u32 = 0x0000_0400;
    const CERT_TRUST_INVALID_NAME_CONSTRAINTS: u32 = 0x0000_0800;
    const CERT_TRUST_HAS_NOT_SUPPORTED_NAME_CONSTRAINT: u32 = 0x0000_1000;
    const CERT_TRUST_HAS_NOT_DEFINED_NAME_CONSTRAINT: u32 = 0x0000_2000;
    const CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT: u32 = 0x0000_4000;
    const CERT_TRUST_HAS_EXCLUDED_NAME_CONSTRAINT: u32 = 0x0000_8000;
    const CERT_TRUST_IS_PARTIAL_CHAIN: u32 = 0x0001_0000;
    const CERT_TRUST_HAS_WEAK_SIGNATURE: u32 = 0x0010_0000;
    const CERT_TRUST_IS_OFFLINE_REVOCATION: u32 = 0x0100_0000;
    const CERT_TRUST_HAS_NOT_SUPPORTED_CRITICAL_EXT: u32 = 0x0800_0000;
    const CERT_TRUST_IS_EXPLICIT_DISTRUST: u32 = 0x0400_0000;

    if status == CERT_TRUST_NO_ERROR {
        return Ok(());
    }
    if (status & CERT_TRUST_IS_REVOKED) != 0 {
        return Err(VerifyError::CertificateRevoked);
    }
    if (status & CERT_TRUST_IS_OFFLINE_REVOCATION) != 0 {
        return Err(VerifyError::UnableToGetCrl);
    }
    if (status & CERT_TRUST_HAS_WEAK_SIGNATURE) != 0 {
        return Err(VerifyError::CertificateSignatureFailure);
    }
    if (status & CERT_TRUST_IS_EXPLICIT_DISTRUST) != 0 {
        return Err(VerifyError::CertificateUntrusted);
    }
    if (status & CERT_TRUST_IS_NOT_SIGNATURE_VALID) != 0 {
        return Err(VerifyError::CertificateSignatureFailure);
    }
    // Report unknown-issuer failures before time/constraint bits when the
    // chain could not reach a trusted Windows root, matching Linux/macOS/Go.
    if (status & (CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN)) != 0 {
        return Err(VerifyError::UnableToGetIssuerCertificateLocally);
    }
    if (status & CERT_TRUST_IS_NOT_TIME_VALID) != 0 {
        return Err(if is_chain_not_yet_valid(leaf, extra_certs, now) {
            VerifyError::CertificateNotYetValid
        } else {
            VerifyError::CertificateExpired
        });
    }
    if (status & (CERT_TRUST_HAS_EXCLUDED_NAME_CONSTRAINT | CERT_TRUST_INVALID_NAME_CONSTRAINTS))
        != 0
    {
        return Err(VerifyError::ExcludedViolation);
    }
    if (status
        & (CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT
            | CERT_TRUST_HAS_NOT_DEFINED_NAME_CONSTRAINT))
        != 0
    {
        return Err(VerifyError::PermittedViolation);
    }
    if (status & CERT_TRUST_HAS_NOT_SUPPORTED_NAME_CONSTRAINT) != 0 {
        return Err(VerifyError::UnsupportedConstraintType);
    }
    if (status & (CERT_TRUST_HAS_NOT_SUPPORTED_CRITICAL_EXT | CERT_TRUST_INVALID_EXTENSION)) != 0 {
        return Err(VerifyError::UnhandledCriticalExtension);
    }
    if (status & CERT_TRUST_INVALID_BASIC_CONSTRAINTS) != 0 {
        return Err(VerifyError::InvalidCa);
    }
    if (status & CERT_TRUST_INVALID_POLICY_CONSTRAINTS) != 0 {
        return Err(VerifyError::InvalidPolicyExtension);
    }
    if (status & CERT_TRUST_IS_NOT_VALID_FOR_USAGE) != 0 {
        return Err(VerifyError::InvalidPurpose);
    }
    Err(VerifyError::UnableToGetIssuerCertificateLocally)
}

// ---------------------------------------------------------------------------
// macOS / iOS platform verifier (`root_darwin.go` + `internal/macos`)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod darwin {
    use core::ffi::c_void;
    use core::ptr;

    use super::*;

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFMutableArrayRef = *mut c_void;
    type CFDateRef = *const c_void;
    type CFErrorRef = *const c_void;
    type SecCertificateRef = *const c_void;
    type SecPolicyRef = *const c_void;
    type SecTrustRef = *mut c_void;
    type CFIndex = isize;
    type CFTimeInterval = f64;
    type Boolean = u8;
    type OSStatus = i32;

    // Apple CFAbsoluteTime epoch (2001-01-01 00:00:00 UTC) in Unix seconds.
    const APPLE_EPOCH_UNIX_SECS: i64 = 978_307_200;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: CFTypeRef);
        fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFArrayCreateMutable(
            allocator: CFAllocatorRef,
            capacity: CFIndex,
            callbacks: *const c_void,
        ) -> CFMutableArrayRef;
        fn CFArrayAppendValue(the_array: CFMutableArrayRef, value: *const c_void);
        fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> *const c_void;
        fn CFDateCreate(allocator: CFAllocatorRef, at: CFTimeInterval) -> CFDateRef;
        fn CFErrorGetCode(err: CFErrorRef) -> CFIndex;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecCertificateCreateWithData(
            allocator: CFAllocatorRef,
            data: CFDataRef,
        ) -> SecCertificateRef;
        fn SecCertificateCopyData(certificate: SecCertificateRef) -> CFDataRef;
        fn SecPolicyCreateSSL(server: Boolean, hostname: CFStringRef) -> SecPolicyRef;
        fn SecPolicyCreateBasicX509() -> SecPolicyRef;
        fn SecTrustCreateWithCertificates(
            certificates: CFTypeRef,
            policies: CFTypeRef,
            trust: *mut SecTrustRef,
        ) -> OSStatus;
        fn SecTrustSetVerifyDate(trust: SecTrustRef, verify_date: CFDateRef) -> OSStatus;
        fn SecTrustSetNetworkFetchAllowed(trust: SecTrustRef, allowed: Boolean) -> OSStatus;
        fn SecTrustEvaluateWithError(trust: SecTrustRef, error: *mut CFErrorRef) -> Boolean;
        fn SecTrustCopyCertificateChain(trust: SecTrustRef) -> CFArrayRef;
    }

    struct CfRefGuard(CFTypeRef);

    impl Drop for CfRefGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a non-null CoreFoundation object owned by this guard
                // (created/copied under the CF Create Rule) and has not been released yet.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    /// Mirrors Go's `ReleaseCFArray`: because `CFArrayCreateMutable` is invoked
    /// with `NULL` callbacks to avoid binding data symbols, each appended
    /// element retains its initial create-rule reference count and is released
    /// explicitly before releasing the array container.
    struct CfManualArrayGuard(CFMutableArrayRef);

    impl Drop for CfManualArrayGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid `CFMutableArrayRef` created with NULL callbacks;
                // every element in `0..count` is an owned CF object appended by `verify` and
                // each element plus the array itself is released exactly once here.
                unsafe {
                    let count = CFArrayGetCount(self.0);
                    for i in 0..count {
                        let item = CFArrayGetValueAtIndex(self.0, i);
                        if !item.is_null() {
                            CFRelease(item);
                        }
                    }
                    CFRelease(self.0);
                }
            }
        }
    }

    fn create_sec_certificate(cert: &Certificate) -> Result<SecCertificateRef, VerifyError> {
        let der = cert.encode();
        let Ok(der_len) = CFIndex::try_from(der.len()) else {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: certificate DER exceeds CFData length limit"),
            )));
        };
        // SAFETY: `der.as_ptr()` is valid for `der_len` readable bytes for the duration of the call,
        // and `ptr::null()` selects `kCFAllocatorDefault`.
        let data = unsafe { CFDataCreate(ptr::null(), der.as_ptr(), der_len) };
        if data.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: CFDataCreate failed"),
            )));
        }
        let _data_guard = CfRefGuard(data);
        // SAFETY: `data` is a non-null `CFDataRef` alive via `_data_guard`, and `ptr::null()`
        // selects the default allocator.
        let sec_cert = unsafe { SecCertificateCreateWithData(ptr::null(), data) };
        if sec_cert.is_null() {
            return Err(VerifyError::UnableToGetIssuerCertificateLocally);
        }
        Ok(sec_cert)
    }

    fn export_certificate(cert_ref: SecCertificateRef) -> Result<Certificate, VerifyError> {
        if cert_ref.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: null SecCertificateRef in verified chain"),
            )));
        }
        // SAFETY: `cert_ref` is non-null and borrowed from the live `CFArrayRef` returned by
        // `SecTrustCopyCertificateChain`.
        let data = unsafe { SecCertificateCopyData(cert_ref) };
        if data.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: SecCertificateCopyData failed"),
            )));
        }
        let _data_guard = CfRefGuard(data);
        // SAFETY: `data` is a valid non-null `CFDataRef` owned by `_data_guard`.
        let len = unsafe { CFDataGetLength(data) };
        // SAFETY: `data` is a valid non-null `CFDataRef` owned by `_data_guard`.
        let ptr = unsafe { CFDataGetBytePtr(data) };
        if len <= 0 || ptr.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: empty DER from SecCertificateCopyData"),
            )));
        }
        // SAFETY: `CFDataGetBytePtr` returned a non-null pointer to `len` initialized immutable
        // bytes that remain valid while `_data_guard` keeps `data` alive.
        let slice = unsafe { core::slice::from_raw_parts(ptr, len as usize) };
        Certificate::parse(slice).map_err(VerifyError::Other)
    }

    pub(super) fn verify(
        store: &Store,
        leaf: &Certificate,
        options: &VerifyOptions,
    ) -> Result<Vec<Certificate>, VerifyError> {
        let now = options.time.or_else(system_time);

        // SAFETY: `ptr::null()` selects the default allocator and NULL callbacks (elements are
        // released manually by `CfManualArrayGuard`).
        let certs = unsafe { CFArrayCreateMutable(ptr::null(), 0, ptr::null()) };
        if certs.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: CFArrayCreateMutable failed"),
            )));
        }
        let _certs_guard = CfManualArrayGuard(certs);

        let leaf_ref = create_sec_certificate(leaf)?;
        // SAFETY: `certs` is a valid mutable `CFArrayRef` and ownership of the create-rule
        // `leaf_ref` is transferred into `_certs_guard`.
        unsafe { CFArrayAppendValue(certs, leaf_ref) };

        for intermediate in &options.untrusted {
            if let Ok(sec_cert) = create_sec_certificate(intermediate) {
                // SAFETY: `certs` is a valid mutable `CFArrayRef` and ownership of `sec_cert`
                // is transferred into `_certs_guard`.
                unsafe { CFArrayAppendValue(certs, sec_cert) };
            }
        }

        // SAFETY: `ptr::null()` selects the default allocator and NULL callbacks (elements are
        // released manually by `CfManualArrayGuard`).
        let policies = unsafe { CFArrayCreateMutable(ptr::null(), 0, ptr::null()) };
        if policies.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: CFArrayCreateMutable failed"),
            )));
        }
        let _policies_guard = CfManualArrayGuard(policies);

        // SAFETY: `SecPolicyCreateSSL` accepts a boolean flag and nullable hostname `CFStringRef`,
        // and `SecPolicyCreateBasicX509` takes no pointers.
        let policy = unsafe {
            match options.purpose {
                Purpose::SslServer => SecPolicyCreateSSL(1, ptr::null()),
                Purpose::SslClient => SecPolicyCreateSSL(0, ptr::null()),
                _ => SecPolicyCreateBasicX509(),
            }
        };
        if policy.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: SecPolicyCreate failed"),
            )));
        }
        // SAFETY: `policies` is a valid mutable `CFArrayRef` and ownership of `policy` is
        // transferred into `_policies_guard`.
        unsafe { CFArrayAppendValue(policies, policy) };

        let mut trust_obj: SecTrustRef = ptr::null_mut();
        // SAFETY: `certs` and `policies` are valid live `CFArrayRef`s and `&mut trust_obj` is a
        // valid writable out-pointer.
        let status = unsafe { SecTrustCreateWithCertificates(certs, policies, &mut trust_obj) };
        if status != 0 || trust_obj.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: SecTrustCreateWithCertificates failed"),
            )));
        }
        let _trust_guard = CfRefGuard(trust_obj);

        // Forbid blocking synchronous HTTP fetches during verification.
        // SAFETY: `trust_obj` is a non-null `SecTrustRef` kept alive by `_trust_guard`.
        let fetch_status = unsafe { SecTrustSetNetworkFetchAllowed(trust_obj, 0) };
        if fetch_status != 0 {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: SecTrustSetNetworkFetchAllowed failed"),
            )));
        }

        if let Some(verify_unix) = now {
            let cf_secs = (verify_unix as i128 - APPLE_EPOCH_UNIX_SECS as i128) as CFTimeInterval;
            // SAFETY: `ptr::null()` selects `kCFAllocatorDefault` and `cf_secs` is a valid `f64`.
            let date_ref = unsafe { CFDateCreate(ptr::null(), cf_secs) };
            if date_ref.is_null() {
                return Err(VerifyError::Other(CryptoError::PkiError(
                    crate::error::PkiError::Other("x509: CFDateCreate failed"),
                )));
            }
            let _date_guard = CfRefGuard(date_ref);
            // SAFETY: `trust_obj` and `date_ref` are both non-null, valid, and kept alive by guards.
            let date_status = unsafe { SecTrustSetVerifyDate(trust_obj, date_ref) };
            if date_status != 0 {
                return Err(VerifyError::Other(CryptoError::PkiError(
                    crate::error::PkiError::Other("x509: SecTrustSetVerifyDate failed"),
                )));
            }
        }

        let mut err_ref: CFErrorRef = ptr::null();
        // SAFETY: `trust_obj` is a valid `SecTrustRef` and `&mut err_ref` is a valid writable
        // out-pointer for an optional retained `CFErrorRef`.
        let trusted = unsafe { SecTrustEvaluateWithError(trust_obj, &mut err_ref) };
        // Always guard `err_ref` immediately so any non-null `CFErrorRef` is released regardless
        // of the boolean return value.
        let _err_guard = CfRefGuard(err_ref);
        if trusted == 0 {
            let code = if !err_ref.is_null() {
                // SAFETY: `err_ref` is non-null and kept alive by `_err_guard` for this scope.
                unsafe { CFErrorGetCode(err_ref) }
            } else {
                0
            };
            return Err(map_darwin_error(code, leaf, &options.untrusted, now));
        }

        // SAFETY: `trust_obj` is a valid evaluated `SecTrustRef` kept alive by `_trust_guard`.
        let chain_ref = unsafe { SecTrustCopyCertificateChain(trust_obj) };
        if chain_ref.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: SecTrustCopyCertificateChain returned null"),
            )));
        }
        let _chain_guard = CfRefGuard(chain_ref);

        // SAFETY: `chain_ref` is a valid non-null `CFArrayRef` owned by `_chain_guard`.
        let count = unsafe { CFArrayGetCount(chain_ref) };
        if count <= 0 {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other(
                    "x509: macos certificate verification returned empty chain",
                ),
            )));
        }

        let mut chain = Vec::with_capacity(count as usize);
        for i in 0..count {
            // SAFETY: `chain_ref` is valid and `0 <= i < count`.
            let cert_ref = unsafe { CFArrayGetValueAtIndex(chain_ref, i) };
            chain.push(export_certificate(cert_ref)?);
        }

        post_check_system_chain(store, &chain, now, options)?;
        Ok(chain)
    }
}

// ---------------------------------------------------------------------------
// Windows platform verifier (`root_windows.go`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod windows {
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr;

    use crate::x509::keys::PublicKey;

    use super::*;

    type Handle = usize;
    type Bool = i32;

    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
    const CERT_STORE_PROV_MEMORY: *const u8 = 2usize as *const u8;
    const CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG: u32 = 0x0000_0004;
    const CERT_STORE_ADD_ALWAYS: u32 = 4;

    const USAGE_MATCH_TYPE_AND: u32 = 0x0000_0000;
    const USAGE_MATCH_TYPE_OR: u32 = 0x0000_0001;
    const CERT_CHAIN_RETURN_LOWER_QUALITY_CONTEXTS: u32 = 0x0000_0080;
    const CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_0004;

    #[repr(C)]
    struct CertContext {
        encoding_type: u32,
        encoded_cert: *const u8,
        length: u32,
        cert_info: *const c_void,
        store: Handle,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CertTrustStatus {
        error_status: u32,
        info_status: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CertEnhKeyUsage {
        length: u32,
        usage_identifiers: *const *const u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CertUsageMatch {
        usage_type: u32,
        usage: CertEnhKeyUsage,
    }

    #[repr(C)]
    struct CertChainPara {
        size: u32,
        requested_usage: CertUsageMatch,
        requested_issuance_policy: CertUsageMatch,
        url_retrieval_timeout: u32,
        check_revocation_freshness_time: u32,
        revocation_freshness_time: u32,
        cache_resync: *const Filetime,
    }

    #[repr(C)]
    struct CertChainElement {
        size: u32,
        cert_context: *const CertContext,
        trust_status: CertTrustStatus,
        revocation_info: *const c_void,
        issuance_usage: *const CertEnhKeyUsage,
        application_usage: *const CertEnhKeyUsage,
        extended_error_info: *const u16,
    }

    #[repr(C)]
    struct CertSimpleChain {
        size: u32,
        trust_status: CertTrustStatus,
        num_elements: u32,
        elements: *const *const CertChainElement,
        trust_list_info: *const c_void,
        has_revocation_freshness_time: u32,
        revocation_freshness_time: u32,
    }

    #[repr(C)]
    struct CertChainContext {
        size: u32,
        trust_status: CertTrustStatus,
        chain_count: u32,
        chains: *const *const CertSimpleChain,
        lower_quality_chain_count: u32,
        lower_quality_chains: *const *const CertChainContext,
        has_revocation_freshness_time: u32,
        revocation_freshness_time: u32,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CertCreateCertificateContext(
            cert_encoding_type: u32,
            cert_encoded: *const u8,
            cert_encoded_len: u32,
        ) -> *const CertContext;
        fn CertFreeCertificateContext(cert_context: *const CertContext) -> Bool;
        fn CertOpenStore(
            store_provider: *const u8,
            encoding_type: u32,
            crypt_prov: usize,
            flags: u32,
            para: *const c_void,
        ) -> Handle;
        fn CertCloseStore(cert_store: Handle, flags: u32) -> Bool;
        fn CertAddCertificateContextToStore(
            cert_store: Handle,
            cert_context: *const CertContext,
            add_disposition: u32,
            store_context: *mut *const CertContext,
        ) -> Bool;
        fn CertGetCertificateChain(
            chain_engine: Handle,
            cert_context: *const CertContext,
            time: *const Filetime,
            additional_store: Handle,
            chain_para: *const CertChainPara,
            flags: u32,
            reserved: *mut c_void,
            chain_context: *mut *const CertChainContext,
        ) -> Bool;
        fn CertFreeCertificateChain(chain_context: *const CertChainContext);
    }

    struct CertContextGuard(*const CertContext);

    impl Drop for CertContextGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned non-null `PCCERT_CONTEXT` returned by CryptoAPI
                // and has not yet been freed.
                unsafe {
                    CertFreeCertificateContext(self.0);
                }
            }
        }
    }

    struct StoreGuard(Handle);

    impl Drop for StoreGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is a valid `HCERTSTORE` opened by `CertOpenStore` with
                // `CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG` and closed exactly once here.
                unsafe {
                    CertCloseStore(self.0, 0);
                }
            }
        }
    }

    struct ChainContextGuard(*const CertChainContext);

    impl Drop for ChainContextGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned non-null `PCCERT_CHAIN_CONTEXT` returned by
                // `CertGetCertificateChain` and freed exactly once here.
                unsafe {
                    CertFreeCertificateChain(self.0);
                }
            }
        }
    }

    fn purpose_eku_cstr(purpose: Purpose) -> Option<&'static [u8]> {
        Some(match purpose {
            Purpose::Any | Purpose::CrlSign => return None,
            Purpose::SslServer => b"1.3.6.1.5.5.7.3.1\0",
            Purpose::SslClient => b"1.3.6.1.5.5.7.3.2\0",
            Purpose::CodeSigning => b"1.3.6.1.5.5.7.3.3\0",
            Purpose::SmimeSign | Purpose::SmimeEncrypt => b"1.3.6.1.5.5.7.3.4\0",
            Purpose::TimeStamping => b"1.3.6.1.5.5.7.3.8\0",
            Purpose::OcspHelper => b"1.3.6.1.5.5.7.3.9\0",
        })
    }

    /// Mirrors Go's `createStoreContext`: creates an in-memory store holding
    /// `leaf` and all `options.untrusted` intermediates, returning the store-bound
    /// `CertContext` whose `store` handle stays alive until freed.
    fn create_store_context(
        leaf: &Certificate,
        options: &VerifyOptions,
    ) -> Result<CertContextGuard, VerifyError> {
        let leaf_der = leaf.encode();
        let Ok(leaf_len) = u32::try_from(leaf_der.len()) else {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: certificate DER exceeds u32 length limit"),
            )));
        };
        // SAFETY: `leaf_der.as_ptr()` is valid for `leaf_len` readable bytes for this call.
        let leaf_ctx = unsafe {
            CertCreateCertificateContext(
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                leaf_der.as_ptr(),
                leaf_len,
            )
        };
        if leaf_ctx.is_null() {
            return Err(VerifyError::UnableToGetIssuerCertificateLocally);
        }
        let _leaf_guard = CertContextGuard(leaf_ctx);

        // SAFETY: `CERT_STORE_PROV_MEMORY` takes a NULL provider parameter and creates an
        // in-memory store whose lifetime is deferred until all its contexts are freed.
        let store_handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_MEMORY,
                0,
                0,
                CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG,
                ptr::null(),
            )
        };
        if store_handle == 0 {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: CertOpenStore failed"),
            )));
        }
        let _store_guard = StoreGuard(store_handle);

        let mut store_ctx: *const CertContext = ptr::null();
        // SAFETY: `store_handle` is a valid open `HCERTSTORE`, `leaf_ctx` is a valid
        // `PCCERT_CONTEXT` kept alive by `_leaf_guard`, and `&mut store_ctx` is a valid out-pointer.
        let added = unsafe {
            CertAddCertificateContextToStore(
                store_handle,
                leaf_ctx,
                CERT_STORE_ADD_ALWAYS,
                &mut store_ctx,
            )
        };
        if added == 0 || store_ctx.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: CertAddCertificateContextToStore failed"),
            )));
        }
        let store_ctx_guard = CertContextGuard(store_ctx);

        for intermediate in &options.untrusted {
            let der = intermediate.encode();
            let Ok(der_len) = u32::try_from(der.len()) else {
                continue;
            };
            // SAFETY: `der.as_ptr()` is valid for `der_len` readable bytes for this call.
            let ctx = unsafe {
                CertCreateCertificateContext(
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    der.as_ptr(),
                    der_len,
                )
            };
            if !ctx.is_null() {
                // SAFETY: `store_handle` is valid, `ctx` is a valid newly-created `PCCERT_CONTEXT`,
                // `ptr::null_mut()` requests no duplicate context out-param, and `ctx` is freed once.
                unsafe {
                    CertAddCertificateContextToStore(
                        store_handle,
                        ctx,
                        CERT_STORE_ADD_ALWAYS,
                        ptr::null_mut(),
                    );
                    CertFreeCertificateContext(ctx);
                }
            }
        }

        Ok(store_ctx_guard)
    }

    /// Extract every `CertSimpleChain` in `chain_ctx` independently.
    ///
    /// Per `wincrypt.h` (`CERT_CHAIN_CONTEXT`), `chains[0]` is always the
    /// end-entity certificate's simple chain (`[leaf, intermediate..., root]`),
    /// whereas any `chains[1..]` are separate simple chains for end-entity
    /// Certificate Trust List (CTL) signers and must not be concatenated onto
    /// the leaf's X.509 issuer chain.
    fn extract_simple_chains(
        chain_ctx: &CertChainContext,
    ) -> Result<Vec<Vec<Certificate>>, VerifyError> {
        if chain_ctx.chains.is_null() || chain_ctx.chain_count == 0 {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other(
                    "x509: windows verifier returned invalid simple chain",
                ),
            )));
        }
        // SAFETY: `chain_ctx.chains` is non-null and CryptoAPI guarantees `chain_count` valid
        // pointers for the lifetime of `chain_ctx`.
        let simple_chains = unsafe {
            core::slice::from_raw_parts(chain_ctx.chains, chain_ctx.chain_count as usize)
        };
        let mut out = Vec::with_capacity(simple_chains.len());
        for &sc_ptr in simple_chains {
            if sc_ptr.is_null() {
                return Err(VerifyError::Other(CryptoError::PkiError(
                    crate::error::PkiError::Other(
                        "x509: windows verifier returned null simple chain",
                    ),
                )));
            }
            // SAFETY: `sc_ptr` is non-null and points to an immutable `CERT_SIMPLE_CHAIN` owned
            // by `chain_ctx`.
            let sc = unsafe { &*sc_ptr };
            if sc.elements.is_null() || sc.num_elements == 0 {
                return Err(VerifyError::Other(CryptoError::PkiError(
                    crate::error::PkiError::Other("x509: windows verifier returned empty chain"),
                )));
            }
            // SAFETY: `sc.elements` is non-null with `sc.num_elements` initialized entries owned
            // by `chain_ctx`.
            let elements =
                unsafe { core::slice::from_raw_parts(sc.elements, sc.num_elements as usize) };
            let mut chain = Vec::with_capacity(elements.len());
            for &elem_ptr in elements {
                if elem_ptr.is_null() {
                    return Err(VerifyError::Other(CryptoError::PkiError(
                        crate::error::PkiError::Other("x509: null chain element"),
                    )));
                }
                // SAFETY: `elem_ptr` is non-null and points to a valid `CERT_CHAIN_ELEMENT` owned
                // by `chain_ctx`.
                let elem = unsafe { &*elem_ptr };
                if elem.cert_context.is_null() {
                    return Err(VerifyError::Other(CryptoError::PkiError(
                        crate::error::PkiError::Other("x509: null cert context in chain element"),
                    )));
                }
                // SAFETY: `elem.cert_context` is non-null and points to a valid `CERT_CONTEXT`
                // kept alive by `chain_ctx`.
                let cert_ctx = unsafe { &*elem.cert_context };
                if cert_ctx.encoded_cert.is_null() || cert_ctx.length == 0 {
                    return Err(VerifyError::Other(CryptoError::PkiError(
                        crate::error::PkiError::Other("x509: empty encoded cert in chain element"),
                    )));
                }
                // SAFETY: `cert_ctx.encoded_cert` is non-null and points to `cert_ctx.length`
                // immutable DER bytes valid for the lifetime of `chain_ctx`.
                let der = unsafe {
                    core::slice::from_raw_parts(cert_ctx.encoded_cert, cert_ctx.length as usize)
                };
                chain.push(Certificate::parse(der).map_err(VerifyError::Other)?);
            }
            out.push(chain);
        }
        Ok(out)
    }

    fn verify_chain_context(
        store: &Store,
        leaf: &Certificate,
        chain_ctx: &CertChainContext,
        now: Option<i64>,
        options: &VerifyOptions,
    ) -> Result<Vec<Certificate>, VerifyError> {
        map_windows_trust_status(
            chain_ctx.trust_status.error_status,
            leaf,
            &options.untrusted,
            now,
        )?;
        let mut simple_chains = extract_simple_chains(chain_ctx)?;

        // Go `root_windows.go`: mitigate CVE-2020-0601 (CurveBall) by
        // re-verifying all ECDSA parent signatures within each simple chain
        // (including any CTL signer simple chains) using our named-curve parser.
        for sc in &simple_chains {
            for (i, parent) in sc[1..].iter().enumerate() {
                if matches!(parent.public_key(), PublicKey::Ec(_)) {
                    sc[i]
                        .verify_signature(parent.public_key())
                        .map_err(|err| match err {
                            CryptoError::AuthenticationFailed => {
                                VerifyError::CertificateSignatureFailure
                            }
                            other => VerifyError::Other(other),
                        })?;
                }
            }
        }

        let primary_chain = simple_chains.swap_remove(0);
        post_check_system_chain(store, &primary_chain, now, options)?;
        Ok(primary_chain)
    }

    pub(super) fn verify(
        store: &Store,
        leaf: &Certificate,
        options: &VerifyOptions,
    ) -> Result<Vec<Certificate>, VerifyError> {
        let now = options.time.or_else(system_time);
        let store_ctx = create_store_context(leaf, options)?;

        let mut eku_oid_ptrs: [*const u8; 1] = [ptr::null()];
        let requested_usage = if let Some(oid_cstr) = purpose_eku_cstr(options.purpose) {
            eku_oid_ptrs[0] = oid_cstr.as_ptr();
            CertUsageMatch {
                usage_type: USAGE_MATCH_TYPE_OR,
                usage: CertEnhKeyUsage {
                    length: 1,
                    usage_identifiers: eku_oid_ptrs.as_ptr(),
                },
            }
        } else {
            CertUsageMatch {
                usage_type: USAGE_MATCH_TYPE_AND,
                usage: CertEnhKeyUsage {
                    length: 0,
                    usage_identifiers: ptr::null(),
                },
            }
        };

        let para = CertChainPara {
            size: size_of::<CertChainPara>() as u32,
            requested_usage,
            requested_issuance_policy: CertUsageMatch {
                usage_type: USAGE_MATCH_TYPE_AND,
                usage: CertEnhKeyUsage {
                    length: 0,
                    usage_identifiers: ptr::null(),
                },
            },
            url_retrieval_timeout: 0,
            check_revocation_freshness_time: 0,
            revocation_freshness_time: 0,
            cache_resync: ptr::null(),
        };

        let verify_ft = now.map(unix_secs_to_filetime);
        let verify_ft_ptr = verify_ft
            .as_ref()
            .map_or(ptr::null(), |ft| ft as *const Filetime);

        let mut top_ctx: *const CertChainContext = ptr::null();
        // SAFETY: `store_ctx.0` is a valid non-null `PCCERT_CONTEXT` returned by
        // `create_store_context` and kept alive by `store_ctx`.
        let additional_store = unsafe { (*store_ctx.0).store };
        // SAFETY: `store_ctx.0` is valid, `verify_ft_ptr` is null or points to `verify_ft`,
        // `additional_store` is kept alive by `store_ctx`, `para` (and `eku_oid_ptrs` / static
        // NUL-terminated OID C-strings) remain live for the call, and `&mut top_ctx` is writable.
        let ok = unsafe {
            CertGetCertificateChain(
                0,
                store_ctx.0,
                verify_ft_ptr,
                additional_store,
                &para,
                CERT_CHAIN_RETURN_LOWER_QUALITY_CONTEXTS | CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
                ptr::null_mut(),
                &mut top_ctx,
            )
        };
        if ok == 0 || top_ctx.is_null() {
            return Err(VerifyError::Other(CryptoError::PkiError(
                crate::error::PkiError::Other("x509: CertGetCertificateChain failed"),
            )));
        }
        let _chain_guard = ChainContextGuard(top_ctx);
        // SAFETY: `top_ctx` is non-null and kept alive as an immutable `CERT_CHAIN_CONTEXT`
        // by `_chain_guard`.
        let top_ref = unsafe { &*top_ctx };

        let top_err = match verify_chain_context(store, leaf, top_ref, now, options) {
            Ok(chain) => return Ok(chain),
            Err(err) => err,
        };

        if top_ref.lower_quality_chain_count > 0 && !top_ref.lower_quality_chains.is_null() {
            // SAFETY: `lower_quality_chains` is non-null with `lower_quality_chain_count` entries
            // owned by `top_ref` / `_chain_guard`.
            let lq_slice = unsafe {
                core::slice::from_raw_parts(
                    top_ref.lower_quality_chains,
                    top_ref.lower_quality_chain_count as usize,
                )
            };
            for &lq_ptr in lq_slice {
                if !lq_ptr.is_null() {
                    // SAFETY: `lq_ptr` is non-null and points to an immutable `CERT_CHAIN_CONTEXT`
                    // owned by `_chain_guard`.
                    let lq_ref = unsafe { &*lq_ptr };
                    if let Ok(chain) = verify_chain_context(store, leaf, lq_ref, now, options) {
                        return Ok(chain);
                    }
                }
            }
        }

        Err(top_err)
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn system_verify(
    store: &Store,
    leaf: &Certificate,
    options: &VerifyOptions,
) -> Result<Vec<Certificate>, VerifyError> {
    darwin::verify(store, leaf, options)
}

#[cfg(target_os = "windows")]
pub(crate) fn system_verify(
    store: &Store,
    leaf: &Certificate,
    options: &VerifyOptions,
) -> Result<Vec<Certificate>, VerifyError> {
    windows::verify(store, leaf, options)
}
