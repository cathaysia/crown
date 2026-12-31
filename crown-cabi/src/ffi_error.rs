//! Zero-allocation, thread-local structured errors for the C ABI.
//!
//! Each thread keeps a code and a pointer to a static NUL-terminated message.
//! Nothing here allocates or formats, so recording an error cannot itself panic
//! under normal use. [`crate::ffi_catch`] clears the slot on entry and records
//! [`CROWN_ERR_PANIC`] if the body unwinds.

use std::cell::Cell;
use std::os::raw::c_char;

use crown::error::CryptoError;

/// ABI generation exported to C as `crown_abi_version`.
pub const CROWN_ABI_VERSION: u32 = 1;

pub const CROWN_OK: i32 = 0;
pub const CROWN_ERR_GENERIC: i32 = -1;
pub const CROWN_ERR_NULL: i32 = -2;
pub const CROWN_ERR_INVALID_ARGUMENT: i32 = -3;
pub const CROWN_ERR_BUFFER_TOO_SMALL: i32 = -4;
pub const CROWN_ERR_INVALID_LENGTH: i32 = -5;
pub const CROWN_ERR_INVALID_KEY: i32 = -6;
pub const CROWN_ERR_AUTHENTICATION: i32 = -7;
pub const CROWN_ERR_DECRYPTION: i32 = -8;
pub const CROWN_ERR_UNSUPPORTED: i32 = -9;
pub const CROWN_ERR_RNG: i32 = -10;
pub const CROWN_ERR_PANIC: i32 = -11;
pub const CROWN_ERR_MISMATCH: i32 = -12;
pub const CROWN_ERR_PASSWORD: i32 = -13;
pub const CROWN_ERR_PKI: i32 = -14;
pub const CROWN_ERR_OVERFLOW: i32 = -15;

const EMPTY_MSG: &[u8] = b"\0";

struct LastError {
    code: Cell<i32>,
    message: Cell<*const c_char>,
}

thread_local! {
    static LAST_ERROR: LastError = const {
        LastError {
            code: Cell::new(CROWN_OK),
            message: Cell::new(EMPTY_MSG.as_ptr().cast()),
        }
    };
}

/// Record `code` and a static NUL-terminated `msg` on this thread.
///
/// `msg` must include the trailing NUL. The pointer stays valid for the
/// process lifetime.
pub(crate) fn set_last_error(code: i32, msg: &'static [u8]) {
    LAST_ERROR.with(|slot| {
        slot.code.set(code);
        slot.message.set(msg.as_ptr().cast());
    });
}

pub(crate) fn clear_last_error() {
    set_last_error(CROWN_OK, EMPTY_MSG);
}

pub(crate) fn last_error_code() -> i32 {
    LAST_ERROR.with(|slot| slot.code.get())
}

pub(crate) fn last_error_message() -> *const c_char {
    LAST_ERROR.with(|slot| {
        let ptr = slot.message.get();
        if ptr.is_null() {
            EMPTY_MSG.as_ptr().cast()
        } else {
            ptr
        }
    })
}

pub(crate) fn fail(code: i32, msg: &'static [u8]) -> i32 {
    set_last_error(code, msg);
    -1
}

pub(crate) fn set_last_crypto_error(err: &CryptoError) {
    let (code, msg) = crypto_error_parts(err);
    set_last_error(code, msg);
}

fn crypto_error_parts(err: &CryptoError) -> (i32, &'static [u8]) {
    match err {
        CryptoError::InvalidHasher => (CROWN_ERR_UNSUPPORTED, b"invalid hasher\0"),
        CryptoError::BufferTooSmall => (CROWN_ERR_BUFFER_TOO_SMALL, b"buffer too small\0"),
        CryptoError::UnsupportedBlockSize(_) => {
            (CROWN_ERR_UNSUPPORTED, b"unsupported block size\0")
        }
        CryptoError::MessageTooLarge => (CROWN_ERR_INVALID_LENGTH, b"message too large\0"),
        CryptoError::InvalidHashSize(_) => (CROWN_ERR_INVALID_LENGTH, b"invalid hash size\0"),
        CryptoError::UnsupportedOperation(_) => (CROWN_ERR_UNSUPPORTED, b"unsupported operation\0"),
        CryptoError::InvalidRound(_) => (CROWN_ERR_INVALID_ARGUMENT, b"invalid round count\0"),
        CryptoError::InvalidNonceSize { .. } => {
            (CROWN_ERR_INVALID_LENGTH, b"invalid nonce length\0")
        }
        CryptoError::InvalidTagSize { .. } => (CROWN_ERR_INVALID_LENGTH, b"invalid tag size\0"),
        CryptoError::InvalidBlockSize(_) => (CROWN_ERR_INVALID_LENGTH, b"invalid block size\0"),
        CryptoError::InvalidParameter(_) => (CROWN_ERR_INVALID_ARGUMENT, b"invalid parameter\0"),
        CryptoError::InvalidKeySize { .. } => (CROWN_ERR_INVALID_KEY, b"invalid key size\0"),
        CryptoError::InvalidIvSize(_) => (CROWN_ERR_INVALID_LENGTH, b"invalid iv size\0"),
        CryptoError::CounterOverflow => (CROWN_ERR_OVERFLOW, b"counter overflow\0"),
        CryptoError::InvalidLength => (CROWN_ERR_INVALID_LENGTH, b"invalid input size\0"),
        CryptoError::AuthenticationFailed => (CROWN_ERR_AUTHENTICATION, b"authentication failed\0"),
        CryptoError::DecryptionFailed => (CROWN_ERR_DECRYPTION, b"decryption failed\0"),
        CryptoError::InvalidKey(_) => (CROWN_ERR_INVALID_KEY, b"invalid key\0"),
        CryptoError::InvalidSignature(_) => (CROWN_ERR_AUTHENTICATION, b"invalid signature\0"),
        CryptoError::SigningFailed(_) => (CROWN_ERR_GENERIC, b"signing failed\0"),
        CryptoError::InvalidHashState => (CROWN_ERR_INVALID_ARGUMENT, b"invalid hash state\0"),
        CryptoError::InvalidHashIdentifier => {
            (CROWN_ERR_INVALID_ARGUMENT, b"invalid hash identifier\0")
        }
        CryptoError::Asn1Error(_) => (CROWN_ERR_PKI, b"asn.1 error\0"),
        CryptoError::PkiError(_) => (CROWN_ERR_PKI, b"pki error\0"),
        CryptoError::Utf8Error(_) => (CROWN_ERR_INVALID_ARGUMENT, b"invalid utf-8\0"),
        CryptoError::MismatchedHashAndPassword => {
            (CROWN_ERR_MISMATCH, b"mismatched hash and password\0")
        }
        CryptoError::HashTooShort => (CROWN_ERR_INVALID_LENGTH, b"hash too short\0"),
        CryptoError::HashVersionTooNew(_) => (CROWN_ERR_UNSUPPORTED, b"hash version too new\0"),
        CryptoError::InvalidHashPrefix(_) => (CROWN_ERR_INVALID_ARGUMENT, b"invalid hash prefix\0"),
        CryptoError::InvalidCost(_) => (CROWN_ERR_INVALID_ARGUMENT, b"invalid cost\0"),
        CryptoError::PasswordTooLong => (CROWN_ERR_PASSWORD, b"password too long\0"),
        CryptoError::UnpadError => (CROWN_ERR_DECRYPTION, b"unpad error\0"),
        CryptoError::PadError => (CROWN_ERR_INVALID_ARGUMENT, b"pad error\0"),
        CryptoError::RngError => (CROWN_ERR_RNG, b"random number generator failure\0"),
        _ => (CROWN_ERR_GENERIC, b"cryptographic error\0"),
    }
}

pub(crate) fn set_verify_error(err: &crown::x509::VerifyError) {
    use crown::x509::VerifyError;
    if let VerifyError::Other(inner) = err {
        set_last_crypto_error(inner);
        return;
    }
    let msg: &'static [u8] = match err {
        VerifyError::UnableToGetIssuerCertificate => b"unable to get issuer certificate\0",
        VerifyError::UnableToGetCrl => b"unable to get certificate crl\0",
        VerifyError::CertificateSignatureFailure => b"certificate signature failure\0",
        VerifyError::CrlSignatureFailure => b"crl signature failure\0",
        VerifyError::CertificateNotYetValid => b"certificate is not yet valid\0",
        VerifyError::CertificateExpired => b"certificate has expired\0",
        VerifyError::CrlNotYetValid => b"crl is not yet valid\0",
        VerifyError::CrlExpired => b"crl has expired\0",
        VerifyError::DepthZeroSelfSignedCertificate => b"self-signed certificate\0",
        VerifyError::SelfSignedCertificateInChain => b"self-signed certificate in chain\0",
        VerifyError::UnableToGetIssuerCertificateLocally => {
            b"unable to get local issuer certificate\0"
        }
        VerifyError::CertificateRevoked => b"certificate revoked\0",
        VerifyError::PathLengthExceeded => b"path length constraint exceeded\0",
        VerifyError::InvalidPurpose => b"unsupported certificate purpose\0",
        VerifyError::CertificateUntrusted => b"certificate not trusted\0",
        VerifyError::AuthorityKeyIdentifierMismatch => b"authority key identifier mismatch\0",
        VerifyError::KeyUsageNoCertSign => b"key usage does not include certificate signing\0",
        VerifyError::UnhandledCriticalExtension => b"unhandled critical extension\0",
        VerifyError::KeyUsageNoCrlSign => b"key usage does not include crl signing\0",
        VerifyError::UnhandledCriticalCrlExtension => b"unhandled critical crl extension\0",
        VerifyError::InvalidNonCa => b"invalid non-ca certificate\0",
        VerifyError::InvalidPolicyExtension => b"invalid policy extension\0",
        VerifyError::NoExplicitPolicy => b"no explicit policy\0",
        VerifyError::DifferentCrlScope => b"different crl scope\0",
        VerifyError::PermittedViolation => b"permitted subtree violation\0",
        VerifyError::ExcludedViolation => b"excluded subtree violation\0",
        VerifyError::UnsupportedConstraintDistance => b"unsupported name constraint distance\0",
        VerifyError::UnsupportedConstraintType => b"unsupported name constraint type\0",
        VerifyError::UnsupportedNameSyntax => b"unsupported or invalid name syntax\0",
        VerifyError::HostnameMismatch => b"hostname mismatch\0",
        VerifyError::InvalidCa => b"invalid ca certificate\0",
        VerifyError::Other(_) => b"certificate verification error\0",
        _ => b"certificate verification error\0",
    };
    set_last_error(err.code(), msg);
}
