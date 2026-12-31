//! PEM (RFC 7468) armour.
//!
//! [`encode`] wraps DER bytes into the usual `-----BEGIN X-----` form with
//! 64-character base64 lines. [`parse`] extracts every block from a text
//! buffer, tolerating CRLF line endings, blank lines and RFC 1421 header
//! lines.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, CryptoResult};

/// A decoded PEM block.
///
/// [`Debug`] output omits the raw payload bytes (which may contain private keys)
/// and `data` is zeroized on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct PemBlock {
    /// The label between `BEGIN` and `END`.
    pub label: String,
    /// The decoded DER payload.
    pub data: Vec<u8>,
}

impl PemBlock {
    /// Consume this block and return its decoded payload bytes.
    #[must_use]
    pub fn into_data(mut self) -> Vec<u8> {
        core::mem::take(&mut self.data)
    }

    /// Consume this block and return its decoded payload wrapped in
    /// [`Zeroizing`] so secret material (such as private keys) stays zeroized
    /// on drop.
    #[must_use]
    pub fn into_zeroizing_data(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(core::mem::take(&mut self.data))
    }
}

impl core::fmt::Debug for PemBlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PemBlock")
            .field("label", &self.label)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl Zeroize for PemBlock {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl Drop for PemBlock {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

/// Encode `data` as a PEM block with the given label.
///
/// The label must be non-empty printable ASCII.
#[must_use]
pub fn encode(label: &str, data: &[u8]) -> String {
    let mut out = String::new();
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let body = base64_encode(data);
    for chunk in body.as_bytes().chunks(64) {
        // The body is pure ASCII base64.
        out.push_str(core::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Parse every PEM block in `input`.
pub fn parse(input: &str) -> CryptoResult<Vec<PemBlock>> {
    let mut blocks = Vec::new();
    let mut lines = input.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("-----BEGIN ") else {
            continue;
        };
        let Some(label) = rest.strip_suffix("-----") else {
            return Err(CryptoError::Asn1Error(crate::error::Asn1Error::InvalidPem));
        };
        let mut body = String::new();
        loop {
            let Some(line) = lines.next() else {
                return Err(CryptoError::Asn1Error(crate::error::Asn1Error::InvalidPem));
            };
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("-----END ") {
                let end_label = rest
                    .strip_suffix("-----")
                    .ok_or(CryptoError::Asn1Error(crate::error::Asn1Error::InvalidPem))?;
                if end_label != label {
                    return Err(CryptoError::Asn1Error(crate::error::Asn1Error::InvalidPem));
                }
                break;
            }
            // RFC 1421 headers (e.g. Proc-Type) carry a colon; skip them.
            if line.contains(':') {
                continue;
            }
            for c in line.chars() {
                if !c.is_whitespace() {
                    body.push(c);
                }
            }
        }
        blocks.push(PemBlock {
            label: label.to_string(),
            data: base64_decode(&body)?,
        });
    }
    if blocks.is_empty() {
        return Err(CryptoError::Asn1Error(crate::error::Asn1Error::InvalidPem));
    }
    Ok(blocks)
}

/// Parse the first PEM block in `input`.
pub fn parse_first(input: &str) -> CryptoResult<PemBlock> {
    parse(input)?
        .into_iter()
        .next()
        .ok_or(CryptoError::Asn1Error(crate::error::Asn1Error::InvalidPem))
}

/// Encode bytes as standard padded RFC 4648 Base64 (without line breaks).
#[must_use]
pub fn base64_encode(data: &[u8]) -> String {
    crate::utils::base64::encode_standard(data)
}

/// Decode standard padded RFC 4648 Base64 (whitespace must already be stripped).
pub fn base64_decode(text: &str) -> CryptoResult<Vec<u8>> {
    use crate::utils::base64::Base64DecodeError;
    crate::utils::base64::decode_standard_padded(text.as_bytes()).map_err(|err| match err {
        Base64DecodeError::DataAfterPadding => {
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidBase64)
        }
        Base64DecodeError::InvalidCharacter => {
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidBase64)
        }
        Base64DecodeError::InvalidLength => {
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidBase64)
        }
    })
}
