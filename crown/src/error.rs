//! Structured, allocation-free cryptographic errors.
//!
//! `CryptoError` is `Copy`, `Eq`, and implements `core::error::Error` on every
//! target, including bare-metal `no_std`. `CryptoError::kind` returns a coarse
//! `ErrorKind`. `Error::source` recovers a typed `KeyError`, `SignatureError`,
//! `ParameterError`, `Asn1Error`, or `PkiError`.

use core::fmt;

/// Coarse, matchable category of a [`CryptoError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The caller supplied structurally invalid input.
    InvalidInput,
    /// A key, key component, or key encoding is invalid.
    InvalidKey,
    /// A signature encoding or range check failed.
    InvalidSignature,
    /// An authentication tag, MAC, or signature check failed.
    AuthenticationFailed,
    /// Public-key or key-wrap decryption failed.
    DecryptionFailed,
    /// A signing operation failed.
    SigningFailed,
    /// The algorithm, mode, or parameter combination is unsupported.
    Unsupported,
    /// The destination buffer is smaller than the required output.
    BufferTooSmall,
    /// The message exceeds the algorithm's length limit.
    MessageTooLarge,
    /// A stream or counter exceeded its keystream limit.
    CounterOverflow,
    /// The CSPRNG failed to produce random bytes.
    RngFailure,
    /// Block padding was invalid or could not be applied.
    Padding,
    /// A password hash was malformed or did not verify.
    Password,
    /// ASN.1, DER, or PEM parsing failed.
    Asn1,
    /// An X.509, CMS, PKCS, OCSP, CMP, CRMF, or timestamp operation failed.
    Pki,
    /// An object was used before it was ready, or its saved state is corrupt.
    InvalidState,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ErrorKind::InvalidInput => "invalid input",
            ErrorKind::InvalidKey => "invalid key",
            ErrorKind::InvalidSignature => "invalid signature",
            ErrorKind::AuthenticationFailed => "authentication failed",
            ErrorKind::DecryptionFailed => "decryption failed",
            ErrorKind::SigningFailed => "signing failed",
            ErrorKind::Unsupported => "unsupported operation",
            ErrorKind::BufferTooSmall => "buffer too small",
            ErrorKind::MessageTooLarge => "message too large",
            ErrorKind::CounterOverflow => "counter overflow",
            ErrorKind::RngFailure => "random number generator failure",
            ErrorKind::Padding => "padding error",
            ErrorKind::Password => "password error",
            ErrorKind::Asn1 => "asn.1 error",
            ErrorKind::Pki => "pki error",
            ErrorKind::InvalidState => "invalid state",
        })
    }
}

impl core::error::Error for ErrorKind {}

/// Why a key or key component was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyError {
    /// A modulus, exponent, or private scalar is zero.
    ZeroKey,
    /// The encoded key has the wrong length.
    InvalidLength,
    /// The key bytes are not a valid encoding.
    InvalidEncoding,
    /// An elliptic-curve point is malformed.
    InvalidPoint,
    /// An elliptic-curve point is not on the claimed curve.
    PointNotOnCurve,
    /// An elliptic-curve point is the identity (point at infinity).
    IdentityPoint,
    /// A Montgomery point has low order.
    SmallOrderPoint,
    /// A scalar could not be sampled or is not a valid field element.
    InvalidScalar,
    /// A key component is outside its accepted range.
    OutOfRange,
    /// An RSA or finite-field modulus is invalid.
    InvalidModulus,
    /// A public or private exponent is invalid.
    InvalidExponent,
    /// RSA CRT parameters are incomplete or inconsistent.
    InvalidCrt,
    /// The key is degenerate or otherwise weak.
    WeakKey,
    /// Key material does not match its parameters, curve, or checksum.
    Mismatch,
    /// A key failure that does not fit a more specific variant.
    Other(&'static str),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::ZeroKey => f.write_str("zero key"),
            KeyError::InvalidLength => f.write_str("invalid key length"),
            KeyError::InvalidEncoding => f.write_str("invalid key encoding"),
            KeyError::InvalidPoint => f.write_str("invalid point"),
            KeyError::PointNotOnCurve => f.write_str("point is not on the curve"),
            KeyError::IdentityPoint => f.write_str("point at infinity"),
            KeyError::SmallOrderPoint => f.write_str("small-order point"),
            KeyError::InvalidScalar => f.write_str("invalid scalar"),
            KeyError::OutOfRange => f.write_str("key component out of range"),
            KeyError::InvalidModulus => f.write_str("invalid modulus"),
            KeyError::InvalidExponent => f.write_str("invalid exponent"),
            KeyError::InvalidCrt => f.write_str("invalid crt parameters"),
            KeyError::WeakKey => f.write_str("weak key"),
            KeyError::Mismatch => f.write_str("key mismatch"),
            KeyError::Other(msg) => f.write_str(msg),
        }
    }
}

impl core::error::Error for KeyError {}

/// Why signature bytes were rejected before cryptographic verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureError {
    /// The signature has the wrong length.
    InvalidLength,
    /// The signature encoding is malformed.
    InvalidEncoding,
    /// The signature encoding is not the canonical form.
    NonCanonical,
    /// An `r` or `s` component is zero or larger than the scalar field.
    OutOfRange,
    /// A PSS (or similar) salt length is invalid.
    InvalidSalt,
    /// A signature failure that does not fit a more specific variant.
    Other(&'static str),
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureError::InvalidLength => f.write_str("invalid signature length"),
            SignatureError::InvalidEncoding => f.write_str("invalid signature encoding"),
            SignatureError::NonCanonical => f.write_str("non-canonical signature"),
            SignatureError::OutOfRange => f.write_str("signature component out of range"),
            SignatureError::InvalidSalt => f.write_str("invalid signature salt"),
            SignatureError::Other(msg) => f.write_str(msg),
        }
    }
}

impl core::error::Error for SignatureError {}

/// Why a domain parameter, KDF input, or context argument was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParameterError {
    /// A length, width, or element count is not accepted.
    InvalidLength,
    /// A parameter value is malformed or inconsistent.
    InvalidValue,
    /// A parameter is outside its accepted range.
    OutOfRange,
    /// Finite-field or elliptic-curve domain parameters are invalid.
    InvalidDomain,
    /// A password-hashing or KDF cost parameter is invalid.
    InvalidCost,
    /// A salt has the wrong length or encoding.
    InvalidSalt,
    /// A signature or KDF context string is invalid.
    InvalidContext,
    /// A parameter failure that does not fit a more specific variant.
    Other(&'static str),
}

impl fmt::Display for ParameterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParameterError::InvalidLength => f.write_str("invalid length"),
            ParameterError::InvalidValue => f.write_str("invalid value"),
            ParameterError::OutOfRange => f.write_str("value out of range"),
            ParameterError::InvalidDomain => f.write_str("invalid domain parameters"),
            ParameterError::InvalidCost => f.write_str("invalid cost parameter"),
            ParameterError::InvalidSalt => f.write_str("invalid salt"),
            ParameterError::InvalidContext => f.write_str("invalid context"),
            ParameterError::Other(msg) => f.write_str(msg),
        }
    }
}

impl core::error::Error for ParameterError {}

/// ASN.1 BER/DER or PEM decoding failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Asn1Error {
    /// The input ended before the value was complete.
    UnexpectedEof,
    /// A tag was not the one the decoder expected.
    UnexpectedTag,
    /// A length was indefinite, oversized, or otherwise illegal.
    InvalidLength,
    /// A length or integer was not in canonical DER form.
    NonCanonical,
    /// Bytes remain after a complete value.
    TrailingData,
    /// Constructed nesting exceeded the decoder's limit.
    DepthExceeded,
    /// An object identifier was empty, truncated, or out of range.
    InvalidOid,
    /// A UTCTime or GeneralizedTime value was invalid.
    InvalidTime,
    /// An INTEGER was empty, negative, or out of range.
    InvalidInteger,
    /// A BIT STRING header or padding was invalid.
    InvalidBitString,
    /// A BOOLEAN was not `0x00` or `0xFF`.
    InvalidBoolean,
    /// A character string was not valid for its tag.
    InvalidUtf8,
    /// PEM armor was missing, mismatched, or truncated.
    InvalidPem,
    /// PEM base64 was corrupt or incorrectly padded.
    InvalidBase64,
    /// An ASN.1 failure that does not fit a more specific variant.
    Other(&'static str),
}

impl fmt::Display for Asn1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Asn1Error::UnexpectedEof => f.write_str("unexpected end of data"),
            Asn1Error::UnexpectedTag => f.write_str("unexpected tag"),
            Asn1Error::InvalidLength => f.write_str("invalid length"),
            Asn1Error::NonCanonical => f.write_str("non-canonical encoding"),
            Asn1Error::TrailingData => f.write_str("trailing data"),
            Asn1Error::DepthExceeded => f.write_str("nesting too deep"),
            Asn1Error::InvalidOid => f.write_str("invalid object identifier"),
            Asn1Error::InvalidTime => f.write_str("invalid time"),
            Asn1Error::InvalidInteger => f.write_str("invalid integer"),
            Asn1Error::InvalidBitString => f.write_str("invalid bit string"),
            Asn1Error::InvalidBoolean => f.write_str("invalid boolean"),
            Asn1Error::InvalidUtf8 => f.write_str("invalid character string"),
            Asn1Error::InvalidPem => f.write_str("invalid pem"),
            Asn1Error::InvalidBase64 => f.write_str("invalid base64"),
            Asn1Error::Other(msg) => f.write_str(msg),
        }
    }
}

impl core::error::Error for Asn1Error {}

/// X.509, CMS, PKCS, OCSP, CMP, CRMF, or RFC 3161 failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PkiError {
    /// A certificate encoding is malformed.
    MalformedCertificate,
    /// A certificate signing request is malformed.
    MalformedCsr,
    /// A certificate revocation list is malformed.
    MalformedCrl,
    /// A certificate or CRL extension is malformed.
    MalformedExtension,
    /// A signature algorithm or its parameters are invalid.
    InvalidSignatureAlgorithm,
    /// A required signed or unsigned attribute is missing.
    MissingAttribute,
    /// A signed message does not contain a signer.
    NoSigners,
    /// The signer certificate was not found or does not match.
    SignerNotFound,
    /// The issuer is not a certification authority.
    NotCa,
    /// A certificate, response, or token is outside its validity window.
    Validity,
    /// A certificate has been revoked.
    Revoked,
    /// Key usage or extended key usage does not allow the operation.
    Purpose,
    /// A critical extension is unrecognized.
    UnsupportedExtension,
    /// A PKCS#12 or CMS MAC did not match.
    MacMismatch,
    /// A password-based MAC or decryption secret was rejected.
    InvalidPassword,
    /// Nesting or path building exceeded its limit.
    DepthExceeded,
    /// A timestamp or CMP status was not granted.
    StatusNotGranted,
    /// The operating-system trust store could not be loaded.
    SystemRootsUnavailable,
    /// A PKI failure that does not fit a more specific variant.
    Other(&'static str),
}

impl fmt::Display for PkiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PkiError::MalformedCertificate => f.write_str("malformed certificate"),
            PkiError::MalformedCsr => f.write_str("malformed certificate request"),
            PkiError::MalformedCrl => f.write_str("malformed certificate revocation list"),
            PkiError::MalformedExtension => f.write_str("malformed certificate extension"),
            PkiError::InvalidSignatureAlgorithm => f.write_str("invalid signature algorithm"),
            PkiError::MissingAttribute => f.write_str("missing attribute"),
            PkiError::NoSigners => f.write_str("no signers"),
            PkiError::SignerNotFound => f.write_str("signer not found"),
            PkiError::NotCa => f.write_str("issuer is not a CA"),
            PkiError::Validity => f.write_str("expired or not yet valid"),
            PkiError::Revoked => f.write_str("certificate revoked"),
            PkiError::Purpose => f.write_str("invalid certificate purpose"),
            PkiError::UnsupportedExtension => f.write_str("unsupported extension"),
            PkiError::MacMismatch => f.write_str("mac mismatch"),
            PkiError::InvalidPassword => f.write_str("invalid password"),
            PkiError::DepthExceeded => f.write_str("depth exceeded"),
            PkiError::StatusNotGranted => f.write_str("status not granted"),
            PkiError::SystemRootsUnavailable => f.write_str("system roots unavailable"),
            PkiError::Other(msg) => f.write_str(msg),
        }
    }
}

impl core::error::Error for PkiError {}

impl From<KeyError> for CryptoError {
    fn from(err: KeyError) -> Self {
        CryptoError::InvalidKey(err)
    }
}

impl From<SignatureError> for CryptoError {
    fn from(err: SignatureError) -> Self {
        CryptoError::InvalidSignature(err)
    }
}

impl From<ParameterError> for CryptoError {
    fn from(err: ParameterError) -> Self {
        CryptoError::InvalidParameter(err)
    }
}

impl From<Asn1Error> for CryptoError {
    fn from(err: Asn1Error) -> Self {
        CryptoError::Asn1Error(err)
    }
}

impl From<PkiError> for CryptoError {
    fn from(err: PkiError) -> Self {
        CryptoError::PkiError(err)
    }
}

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
    InvalidParameter(ParameterError),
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
    InvalidKey(KeyError),
    /// Digital signature encoding or structural range check failed.
    InvalidSignature(SignatureError),
    /// Signing operation failed (for example, nonce sampling exhaustion).
    SigningFailed(&'static str),
    /// Marshaled hash state snapshot is malformed or truncated.
    InvalidHashState,
    /// Marshaled hash state magic identifier does not match the target digest.
    InvalidHashIdentifier,
    /// ASN.1 BER/DER/PEM decoding or structural validation error.
    Asn1Error(Asn1Error),
    /// X.509, CMS, PKCS#7, PKCS#12, OCSP, CMP, CRMF, or RFC 3161 PKI error.
    PkiError(PkiError),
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

impl CryptoError {
    /// Returns the coarse category of this error.
    ///
    /// The category is stable for matching. Finer detail is available from
    /// [`core::error::Error::source`] for [`KeyError`], [`SignatureError`],
    /// [`ParameterError`], [`Asn1Error`], [`PkiError`], and [`core::str::Utf8Error`].
    pub const fn kind(&self) -> ErrorKind {
        match self {
            CryptoError::InvalidHasher
            | CryptoError::InvalidHashSize(_)
            | CryptoError::InvalidRound(_)
            | CryptoError::InvalidNonceSize { .. }
            | CryptoError::InvalidTagSize { .. }
            | CryptoError::InvalidBlockSize(_)
            | CryptoError::InvalidParameter(_)
            | CryptoError::InvalidIvSize(_)
            | CryptoError::InvalidLength
            | CryptoError::InvalidHashIdentifier
            | CryptoError::Utf8Error(_) => ErrorKind::InvalidInput,
            CryptoError::BufferTooSmall => ErrorKind::BufferTooSmall,
            CryptoError::UnsupportedBlockSize(_) | CryptoError::UnsupportedOperation(_) => {
                ErrorKind::Unsupported
            }
            CryptoError::MessageTooLarge => ErrorKind::MessageTooLarge,
            CryptoError::InvalidKeySize { .. } | CryptoError::InvalidKey(_) => {
                ErrorKind::InvalidKey
            }
            CryptoError::CounterOverflow => ErrorKind::CounterOverflow,
            CryptoError::AuthenticationFailed => ErrorKind::AuthenticationFailed,
            CryptoError::DecryptionFailed => ErrorKind::DecryptionFailed,
            CryptoError::InvalidSignature(_) => ErrorKind::InvalidSignature,
            CryptoError::SigningFailed(_) => ErrorKind::SigningFailed,
            CryptoError::InvalidHashState => ErrorKind::InvalidState,
            CryptoError::Asn1Error(_) => ErrorKind::Asn1,
            CryptoError::PkiError(_) => ErrorKind::Pki,
            CryptoError::MismatchedHashAndPassword
            | CryptoError::HashTooShort
            | CryptoError::HashVersionTooNew(_)
            | CryptoError::InvalidHashPrefix(_)
            | CryptoError::InvalidCost(_)
            | CryptoError::PasswordTooLong => ErrorKind::Password,
            CryptoError::UnpadError | CryptoError::PadError => ErrorKind::Padding,
            CryptoError::RngError => ErrorKind::RngFailure,
        }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::InvalidHasher => f.write_str("invalid hasher"),
            CryptoError::BufferTooSmall => f.write_str("buffer too small"),
            CryptoError::UnsupportedBlockSize(size) => {
                write!(f, "unsupported block size: {size}")
            }
            CryptoError::MessageTooLarge => f.write_str("message too large"),
            CryptoError::InvalidHashSize(size) => write!(f, "invalid hash size: {size}"),
            CryptoError::UnsupportedOperation(op) => write!(f, "unsupported operation: {op}"),
            CryptoError::InvalidRound(round) => write!(f, "invalid round: {round}"),
            CryptoError::InvalidNonceSize { expected, actual } => {
                write!(f, "invalid nonce length, expected {expected}, got {actual}")
            }
            CryptoError::InvalidTagSize { expected, actual } => {
                write!(f, "invalid tag size, expected {expected}, got {actual}")
            }
            CryptoError::InvalidBlockSize(size) => write!(f, "invalid block size: {size}"),
            CryptoError::InvalidParameter(err) => write!(f, "invalid parameter: {err}"),
            CryptoError::InvalidKeySize { expected, actual } => {
                write!(f, "invalid key size, expected: {expected}, got: {actual}")
            }
            CryptoError::InvalidIvSize(size) => write!(f, "invalid iv size: {size}"),
            CryptoError::CounterOverflow => f.write_str("counter overflow"),
            CryptoError::InvalidLength => f.write_str("invalid input size"),
            CryptoError::AuthenticationFailed => f.write_str("authentication failed"),
            CryptoError::DecryptionFailed => f.write_str("decryption failed"),
            CryptoError::InvalidKey(err) => write!(f, "invalid key: {err}"),
            CryptoError::InvalidSignature(err) => write!(f, "invalid signature: {err}"),
            CryptoError::SigningFailed(msg) => write!(f, "signing failed: {msg}"),
            CryptoError::InvalidHashState => f.write_str("invalid hash state"),
            CryptoError::InvalidHashIdentifier => f.write_str("invalid hash identifier"),
            CryptoError::Asn1Error(err) => write!(f, "{err}"),
            CryptoError::PkiError(err) => write!(f, "{err}"),
            CryptoError::Utf8Error(_) => f.write_str("invalid UTF-8 sequence"),
            CryptoError::MismatchedHashAndPassword => f.write_str("mismatched hash and password"),
            CryptoError::HashTooShort => f.write_str("hash too short"),
            CryptoError::HashVersionTooNew(version) => {
                write!(f, "hash version too new: {version}")
            }
            CryptoError::InvalidHashPrefix(prefix) => write!(f, "invalid hash prefix: {prefix}"),
            CryptoError::InvalidCost(cost) => write!(f, "invalid cost: {cost}"),
            CryptoError::PasswordTooLong => f.write_str("password too long"),
            CryptoError::UnpadError => f.write_str("unpad error"),
            CryptoError::PadError => f.write_str("pad error"),
            CryptoError::RngError => f.write_str("random number generator failure"),
        }
    }
}

impl core::error::Error for CryptoError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CryptoError::InvalidKey(err) => Some(err),
            CryptoError::InvalidSignature(err) => Some(err),
            CryptoError::InvalidParameter(err) => Some(err),
            CryptoError::Asn1Error(err) => Some(err),
            CryptoError::PkiError(err) => Some(err),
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
    use core::error::Error;
    use core::fmt::Write as _;
    use core::hash::{Hash, Hasher};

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

    struct MixHasher(u64);

    impl Hasher for MixHasher {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            for &byte in bytes {
                self.0 = self
                    .0
                    .wrapping_mul(0x1000_0000_01b3)
                    .wrapping_add(u64::from(byte));
            }
        }
    }

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = MixHasher(0xcbf2_9ce4_8422_2325);
        value.hash(&mut hasher);
        hasher.finish()
    }

    fn assert_display(err: CryptoError, expected: &str) {
        let mut writer = StackWriter::<192>::new();
        write!(&mut writer, "{err}").unwrap();
        assert_eq!(writer.as_str(), expected);
    }

    fn assert_copy_eq_hash_error<T: Copy + Eq + Hash + core::error::Error>() {}

    #[test]
    fn kinds_suberrors_are_copy_eq_hash_and_errors() {
        assert_copy_eq_hash_error::<ErrorKind>();
        assert_copy_eq_hash_error::<KeyError>();
        assert_copy_eq_hash_error::<SignatureError>();
        assert_copy_eq_hash_error::<ParameterError>();
        assert_copy_eq_hash_error::<Asn1Error>();
        assert_copy_eq_hash_error::<PkiError>();

        let point = KeyError::PointNotOnCurve;
        let copied = point;
        assert_eq!(copied, point);
        assert_ne!(point, KeyError::SmallOrderPoint);
        assert_eq!(hash_of(&point), hash_of(&copied));
        assert_eq!(hash_of(&ErrorKind::Pki), hash_of(&ErrorKind::Pki));
        assert_ne!(
            ParameterError::Other("reseed required"),
            ParameterError::Other("division by zero")
        );
        assert_eq!(
            hash_of(&PkiError::Other("x509: bad cert")),
            hash_of(&PkiError::Other("x509: bad cert"))
        );

        const KIND: ErrorKind = CryptoError::BufferTooSmall.kind();
        assert_eq!(KIND, ErrorKind::BufferTooSmall);
    }

    #[test]
    fn kind_covers_every_crypto_error_family() {
        assert_eq!(CryptoError::InvalidHasher.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            CryptoError::InvalidHashSize(3).kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(CryptoError::InvalidRound(1).kind(), ErrorKind::InvalidInput);
        assert_eq!(
            CryptoError::InvalidNonceSize {
                expected: "12",
                actual: 8,
            }
            .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            CryptoError::InvalidTagSize {
                expected: "16",
                actual: 12,
            }
            .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            CryptoError::InvalidBlockSize(7).kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            CryptoError::InvalidParameter(ParameterError::OutOfRange).kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            CryptoError::InvalidIvSize(15).kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(CryptoError::InvalidLength.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            CryptoError::InvalidHashIdentifier.kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            CryptoError::UnsupportedBlockSize(3).kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            CryptoError::UnsupportedOperation("curve").kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            CryptoError::InvalidKeySize {
                expected: "16, 24 or 32",
                actual: 15,
            }
            .kind(),
            ErrorKind::InvalidKey
        );
        assert_eq!(
            CryptoError::InvalidKey(KeyError::InvalidModulus).kind(),
            ErrorKind::InvalidKey
        );
        assert_eq!(
            CryptoError::MessageTooLarge.kind(),
            ErrorKind::MessageTooLarge
        );
        assert_eq!(
            CryptoError::CounterOverflow.kind(),
            ErrorKind::CounterOverflow
        );
        assert_eq!(
            CryptoError::AuthenticationFailed.kind(),
            ErrorKind::AuthenticationFailed
        );
        assert_eq!(
            CryptoError::DecryptionFailed.kind(),
            ErrorKind::DecryptionFailed
        );
        assert_eq!(
            CryptoError::InvalidSignature(SignatureError::NonCanonical).kind(),
            ErrorKind::InvalidSignature
        );
        assert_eq!(
            CryptoError::SigningFailed("nonce").kind(),
            ErrorKind::SigningFailed
        );
        assert_eq!(
            CryptoError::InvalidHashState.kind(),
            ErrorKind::InvalidState
        );
        assert_eq!(
            CryptoError::Asn1Error(Asn1Error::DepthExceeded).kind(),
            ErrorKind::Asn1
        );
        assert_eq!(
            CryptoError::PkiError(PkiError::SystemRootsUnavailable).kind(),
            ErrorKind::Pki
        );
        assert_eq!(
            CryptoError::MismatchedHashAndPassword.kind(),
            ErrorKind::Password
        );
        assert_eq!(CryptoError::HashTooShort.kind(), ErrorKind::Password);
        assert_eq!(
            CryptoError::HashVersionTooNew(9).kind(),
            ErrorKind::Password
        );
        assert_eq!(
            CryptoError::InvalidHashPrefix(b'$').kind(),
            ErrorKind::Password
        );
        assert_eq!(CryptoError::InvalidCost(0).kind(), ErrorKind::Password);
        assert_eq!(CryptoError::PasswordTooLong.kind(), ErrorKind::Password);
        assert_eq!(CryptoError::UnpadError.kind(), ErrorKind::Padding);
        assert_eq!(CryptoError::PadError.kind(), ErrorKind::Padding);
        assert_eq!(CryptoError::RngError.kind(), ErrorKind::RngFailure);
    }

    #[test]
    fn from_suberror_and_source_downcast() {
        let cases = [
            CryptoError::from(KeyError::PointNotOnCurve),
            CryptoError::from(SignatureError::NonCanonical),
            CryptoError::from(ParameterError::OutOfRange),
            CryptoError::from(Asn1Error::TrailingData),
            CryptoError::from(PkiError::Validity),
        ];
        assert_eq!(cases[0], CryptoError::InvalidKey(KeyError::PointNotOnCurve));
        assert_eq!(
            cases[1],
            CryptoError::InvalidSignature(SignatureError::NonCanonical)
        );
        assert_eq!(
            cases[2],
            CryptoError::InvalidParameter(ParameterError::OutOfRange)
        );
        assert_eq!(cases[3], CryptoError::Asn1Error(Asn1Error::TrailingData));
        assert_eq!(cases[4], CryptoError::PkiError(PkiError::Validity));

        assert_eq!(
            cases[0]
                .source()
                .and_then(|source| source.downcast_ref::<KeyError>()),
            Some(&KeyError::PointNotOnCurve)
        );
        assert_eq!(
            cases[1]
                .source()
                .and_then(|source| source.downcast_ref::<SignatureError>()),
            Some(&SignatureError::NonCanonical)
        );
        assert_eq!(
            cases[2]
                .source()
                .and_then(|source| source.downcast_ref::<ParameterError>()),
            Some(&ParameterError::OutOfRange)
        );
        assert_eq!(
            cases[3]
                .source()
                .and_then(|source| source.downcast_ref::<Asn1Error>()),
            Some(&Asn1Error::TrailingData)
        );
        assert_eq!(
            cases[4]
                .source()
                .and_then(|source| source.downcast_ref::<PkiError>()),
            Some(&PkiError::Validity)
        );
        assert!(cases[0]
            .source()
            .unwrap()
            .downcast_ref::<PkiError>()
            .is_none());
        assert!(CryptoError::AuthenticationFailed.source().is_none());
        assert!(CryptoError::RngError.source().is_none());

        let invalid = core::hint::black_box([0xFFu8]);
        let utf8_err = core::str::from_utf8(&invalid).unwrap_err();
        let err = CryptoError::from(utf8_err);
        let copied = err;
        assert_eq!(copied, CryptoError::Utf8Error(utf8_err));
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.source()
                .and_then(|source| source.downcast_ref::<core::str::Utf8Error>()),
            Some(&utf8_err)
        );
    }

    #[test]
    fn display_is_stack_only_and_preserves_other_text() {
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
        assert_display(CryptoError::InvalidBlockSize(7), "invalid block size: 7");
        assert_display(CryptoError::InvalidIvSize(15), "invalid iv size: 15");
        assert_display(CryptoError::AuthenticationFailed, "authentication failed");
        assert_display(CryptoError::RngError, "random number generator failure");
        assert_display(
            CryptoError::InvalidKey(KeyError::PointNotOnCurve),
            "invalid key: point is not on the curve",
        );
        assert_display(
            CryptoError::InvalidKey(KeyError::SmallOrderPoint),
            "invalid key: small-order point",
        );
        assert_display(
            CryptoError::InvalidKey(KeyError::InvalidModulus),
            "invalid key: invalid modulus",
        );
        assert_display(
            CryptoError::InvalidSignature(SignatureError::NonCanonical),
            "invalid signature: non-canonical signature",
        );
        assert_display(
            CryptoError::InvalidParameter(ParameterError::OutOfRange),
            "invalid parameter: value out of range",
        );
        assert_display(
            CryptoError::InvalidParameter(ParameterError::Other("reseed required")),
            "invalid parameter: reseed required",
        );
        assert_display(
            CryptoError::Asn1Error(Asn1Error::TrailingData),
            "trailing data",
        );
        assert_display(
            CryptoError::Asn1Error(Asn1Error::DepthExceeded),
            "nesting too deep",
        );
        assert_display(
            CryptoError::PkiError(PkiError::Validity),
            "expired or not yet valid",
        );
        assert_display(CryptoError::PkiError(PkiError::NotCa), "issuer is not a CA");
        assert_display(CryptoError::PkiError(PkiError::NoSigners), "no signers");
        assert_display(
            CryptoError::PkiError(PkiError::SystemRootsUnavailable),
            "system roots unavailable",
        );
        assert_display(
            CryptoError::PkiError(PkiError::Other("x509: issuer name mismatch")),
            "x509: issuer name mismatch",
        );

        let mut kind = StackWriter::<64>::new();
        write!(&mut kind, "{}", ErrorKind::RngFailure).unwrap();
        assert_eq!(kind.as_str(), "random number generator failure");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn error_variants_display_expected_messages() {
        use alloc::string::ToString;

        assert_eq!(
            CryptoError::PkiError(PkiError::Other("x509: issuer name mismatch")).to_string(),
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
