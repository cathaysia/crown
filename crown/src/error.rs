/// Unified cryptographic error type.
///
/// Zero-allocation and [`Copy`] in all feature configurations (including bare-metal
/// `no_std` without `alloc`), implementing [`core::error::Error`].
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum CryptoError {
    /// Hash factory or hash construction failed.
    InvalidHasher,
    /// Destination buffer is smaller than the required output size.
    BufferTooSmall,
    /// Underlying block cipher has an unsupported block size for the requested mode.
    UnsupportedBlockSize(usize),
    /// Input message or associated data exceeds the algorithm's architectural length limit.
    MessageTooLarge,
    /// Requested digest or output length is invalid for this hash function.
    InvalidHashSize(usize),
    /// Requested cryptographic algorithm, mode, or parameter combination is unsupported.
    UnsupportedOperation(&'static str),
    /// Configured round count is outside the valid range for this cipher.
    InvalidRound(usize),
    /// Nonce length does not match the AEAD or stream cipher specification.
    InvalidNonceSize {
        /// Human-readable description of accepted nonce length(s) in bytes.
        expected: &'static str,
        /// Actual nonce length supplied by the caller.
        actual: usize,
    },
    /// Authentication tag length does not match the AEAD or MAC specification.
    InvalidTagSize {
        /// Human-readable description of accepted tag length(s) in bytes.
        expected: &'static str,
        /// Actual tag length supplied by the caller.
        actual: usize,
    },
    /// Input buffer length does not match the cipher's block size.
    InvalidBlockSize(usize),
    /// Domain parameter, salt, iteration count, or context argument is invalid.
    InvalidParameter(&'static str),
    /// Key length does not match the algorithm's accepted key size(s).
    InvalidKeySize {
        /// Human-readable description of accepted key length(s) in bytes.
        expected: &'static str,
        /// Actual key length supplied by the caller.
        actual: usize,
    },
    /// Initialization vector (IV) length does not match the cipher mode's requirement.
    InvalidIvSize(usize),
    /// Stream or CTR block counter overflowed its maximum keystream limit.
    CounterOverflow,
    /// Input or output slice length is invalid for the operation.
    InvalidLength,
    /// AEAD, MAC, or digital signature verification failed.
    AuthenticationFailed,
    /// Public-key or key-wrap decryption failed.
    DecryptionFailed,
    /// Public or private key encoding or mathematical invariant is invalid.
    InvalidKey(&'static str),
    /// Digital signature encoding or structural range check failed.
    InvalidSignature(&'static str),
    /// Signing operation failed (for example, nonce sampling exhaustion).
    SigningFailed(&'static str),
    /// Marshaled hash state snapshot is malformed or truncated.
    InvalidHashState,
    /// Marshaled hash state magic identifier does not match the target digest.
    InvalidHashIdentifier,
    /// ASN.1 BER/DER/PEM decoding or structural validation error.
    Asn1Error(&'static str),
    /// X.509, CMS, PKCS#7, PKCS#12, OCSP, CMP, CRMF, or RFC 3161 PKI error.
    PkiError(&'static str),
    /// Byte sequence is not valid UTF-8.
    Utf8Error(core::str::Utf8Error),
    /// Password verification failed against the encoded password hash.
    MismatchedHashAndPassword,
    /// Encoded password hash string or buffer is truncated.
    HashTooShort,
    /// Encoded password hash uses an unsupported newer format version.
    HashVersionTooNew(u8),
    /// Encoded password hash starts with an unrecognized prefix byte.
    InvalidHashPrefix(u8),
    /// Password hash cost parameter is outside the permitted range.
    InvalidCost(u32),
    /// Password exceeds the algorithm's maximum input byte length (e.g., 72 bytes for bcrypt).
    PasswordTooLong,
    /// Block padding validation failed during unpadding.
    UnpadError,
    /// Block padding could not be applied due to invalid block size or offset.
    PadError,
    /// Operating-system or caller-supplied CSPRNG failed to produce random bytes.
    RngError,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CryptoError::InvalidHasher => write!(f, "invalid hasher"),
            CryptoError::BufferTooSmall => write!(f, "buffer too small"),
            CryptoError::UnsupportedBlockSize(size) => {
                write!(f, "unsupported block size: {}", size)
            }
            CryptoError::MessageTooLarge => write!(f, "message too large"),
            CryptoError::InvalidHashSize(size) => write!(f, "invalid hash size: {}", size),
            CryptoError::UnsupportedOperation(op) => write!(f, "unsupported operation: {}", op),
            CryptoError::InvalidRound(round) => write!(f, "invalid round: {}", round),
            CryptoError::InvalidNonceSize { expected, actual } => {
                write!(
                    f,
                    "invalid nonce length, expected {}, got {}",
                    expected, actual
                )
            }
            CryptoError::InvalidTagSize { expected, actual } => {
                write!(f, "invalid tag size, expected {}, got {}", expected, actual)
            }
            CryptoError::InvalidBlockSize(size) => write!(f, "invalid block size: {}", size),
            CryptoError::InvalidParameter(s) => write!(f, "invalid parameter: {}", s),
            CryptoError::InvalidKeySize { expected, actual } => {
                write!(
                    f,
                    "invalid key size, expected: {}, got: {}",
                    expected, actual
                )
            }
            CryptoError::InvalidIvSize(size) => write!(f, "invalid iv size: {}", size),
            CryptoError::CounterOverflow => write!(f, "counter overflow"),
            CryptoError::InvalidLength => write!(f, "invalid input size"),
            CryptoError::AuthenticationFailed => write!(f, "authentication failed"),
            CryptoError::DecryptionFailed => write!(f, "decryption failed"),
            CryptoError::InvalidKey(msg) => write!(f, "invalid key: {}", msg),
            CryptoError::InvalidSignature(msg) => write!(f, "invalid signature: {}", msg),
            CryptoError::SigningFailed(msg) => write!(f, "signing failed: {}", msg),
            CryptoError::InvalidHashState => write!(f, "invalid hash state"),
            CryptoError::InvalidHashIdentifier => write!(f, "invalid hash identifier"),
            CryptoError::Asn1Error(msg) => write!(f, "{}", msg),
            CryptoError::PkiError(msg) => write!(f, "{}", msg),
            CryptoError::Utf8Error(_) => write!(f, "invalid UTF-8 sequence"),
            CryptoError::MismatchedHashAndPassword => write!(f, "mismatched hash and password"),
            CryptoError::HashTooShort => write!(f, "hash too short"),
            CryptoError::HashVersionTooNew(v) => write!(f, "hash version too new: {}", v),
            CryptoError::InvalidHashPrefix(v) => write!(f, "invalid hash prefix: {}", v),
            CryptoError::InvalidCost(v) => write!(f, "invalid cost: {}", v),
            CryptoError::PasswordTooLong => write!(f, "password too long"),
            CryptoError::UnpadError => write!(f, "unpad error"),
            CryptoError::PadError => write!(f, "pad error"),
            CryptoError::RngError => write!(f, "random number generator failure"),
        }
    }
}

impl core::error::Error for CryptoError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CryptoError::Utf8Error(err) => Some(err),
            _ => None,
        }
    }
}

impl From<core::str::Utf8Error> for CryptoError {
    fn from(err: core::str::Utf8Error) -> Self {
        CryptoError::Utf8Error(err)
    }
}

/// Convenience `Result` alias using [`CryptoError`] as the error type.
pub type CryptoResult<T> = Result<T, CryptoError>;

#[cfg(test)]
mod tests {
    use super::*;

    struct StackWriter<const N: usize> {
        buf: [u8; N],
        len: usize,
    }

    impl<const N: usize> StackWriter<N> {
        fn new() -> Self {
            Self {
                buf: [0u8; N],
                len: 0,
            }
        }

        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap()
        }
    }

    impl<const N: usize> core::fmt::Write for StackWriter<N> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let end = self.len.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
            if end > N {
                return Err(core::fmt::Error);
            }
            self.buf[self.len..end].copy_from_slice(bytes);
            self.len = end;
            Ok(())
        }
    }

    fn assert_display(err: CryptoError, expected: &str) {
        use core::fmt::Write;
        let mut w = StackWriter::<128>::new();
        write!(&mut w, "{err}").unwrap();
        assert_eq!(w.as_str(), expected);
    }

    fn assert_copy_and_core_error<T: Copy + Eq + core::error::Error>() {}

    #[test]
    fn crypto_error_is_copy_eq_and_core_error() {
        use core::error::Error;

        assert_copy_and_core_error::<CryptoError>();

        // From<core::str::Utf8Error> conversion, Copy/Eq, and Error::source().
        let invalid = core::hint::black_box([0xFFu8]);
        let utf8_err = core::str::from_utf8(&invalid).unwrap_err();
        let err: CryptoError = utf8_err.into();
        let copied = err;
        assert_eq!(copied, CryptoError::Utf8Error(utf8_err));
        assert_eq!(
            err.source()
                .and_then(|source| source.downcast_ref::<core::str::Utf8Error>()),
            Some(&utf8_err)
        );
        assert!(CryptoError::AuthenticationFailed.source().is_none());
        assert!(CryptoError::PkiError("x509: bad cert").source().is_none());

        // Stack-only Display formatting (no_std, no alloc) for structured variants.
        assert_display(
            CryptoError::InvalidKeySize {
                expected: "16, 24 or 32",
                actual: 15,
            },
            "invalid key size, expected: 16, 24 or 32, got: 15",
        );
        assert_display(
            CryptoError::InvalidNonceSize {
                expected: "12",
                actual: 8,
            },
            "invalid nonce length, expected 12, got 8",
        );
        assert_display(
            CryptoError::InvalidTagSize {
                expected: "16",
                actual: 12,
            },
            "invalid tag size, expected 16, got 12",
        );
        assert_display(err, "invalid UTF-8 sequence");
        assert_display(CryptoError::InvalidBlockSize(7), "invalid block size: 7");
        assert_display(CryptoError::InvalidIvSize(15), "invalid iv size: 15");
        assert_display(CryptoError::AuthenticationFailed, "authentication failed");
        assert_display(CryptoError::RngError, "random number generator failure");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn error_variants_display_expected_messages() {
        use alloc::string::ToString;

        assert_eq!(
            CryptoError::PkiError("x509: issuer name mismatch").to_string(),
            "x509: issuer name mismatch"
        );
        assert_eq!(
            CryptoError::MessageTooLarge.to_string(),
            "message too large"
        );
        assert_eq!(
            CryptoError::AuthenticationFailed.to_string(),
            "authentication failed"
        );
        assert_eq!(
            CryptoError::RngError.to_string(),
            "random number generator failure"
        );
        assert_eq!(
            CryptoError::DecryptionFailed.to_string(),
            "decryption failed"
        );
        assert_eq!(
            CryptoError::UnsupportedOperation("unsupported curve").to_string(),
            "unsupported operation: unsupported curve"
        );
    }
}
