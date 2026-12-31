//! Minimal DER support for PKCS#1 RSAPublicKey/RSAPrivateKey structures
//! (RFC 8017), enough to interoperate with OpenSSL's `rsa_asn1.c` encoders.
//!
//! The parser enforces DER's minimal encodings: no negative or empty
//! INTEGERs, no redundant leading `0x00`, no non-minimal length forms, and
//! no trailing bytes inside or after a SEQUENCE. Buffers that hold private
//! key material are zeroized when dropped on the error path.

use crate::error::{CryptoError, CryptoResult};
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// The eight PKCS#1 private key components: n, e, d, p, q, dp, dq, qinv.
pub type RsaPrivateComponents = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
);

/// Heap bytes that are wiped on drop. Success paths take the vector out
/// with [`Scrub::into_vec`] so only the abandoned copy is cleared.
struct Scrub(Vec<u8>);

impl Drop for Scrub {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Scrub {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }
}

fn encode_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        alloc::vec![len as u8]
    } else if len <= 0xff {
        alloc::vec![0x81, len as u8]
    } else if len <= 0xffff {
        alloc::vec![0x82, (len >> 8) as u8, len as u8]
    } else if len <= 0xff_ffff {
        alloc::vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    } else {
        let be = (len as u64).to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let sig = &be[first..];
        let mut out = Vec::with_capacity(1 + sig.len());
        out.push(0x80 | (sig.len() as u8));
        out.extend_from_slice(sig);
        out
    }
}

fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len_bytes = encode_len(content.len());
    let mut out = Vec::with_capacity(1 + len_bytes.len() + content.len());
    out.push(tag);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(content);
    out
}

/// DER-encode a non-negative INTEGER from its big-endian magnitude
/// (prepends a zero byte when the top bit is set).
pub fn encode_integer(magnitude: &[u8]) -> Vec<u8> {
    let mut content = magnitude;
    // strip leading zeros
    while content.len() > 1 && content[0] == 0 {
        content = &content[1..];
    }
    if content.is_empty() || content == [0] {
        return encode_tlv(0x02, &[0x00]);
    }
    let mut v = Vec::with_capacity(content.len() + 1);
    if content[0] & 0x80 != 0 {
        v.push(0x00);
    }
    v.extend_from_slice(content);
    let out = encode_tlv(0x02, &v);
    v.zeroize();
    out
}

/// A minimal recursive DER parser.
#[derive(Debug)]
pub struct Parser<'a> {
    data: &'a [u8],
}

impl<'a> Parser<'a> {
    /// Creates a new DER parser over `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Parser { data }
    }

    /// Returns `true` when all input bytes have been consumed.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Read one TLV; returns `(tag, content)`.
    ///
    /// Rejects indefinite lengths and non-minimal length encodings (long form
    /// for a value that fits in short form, or a length whose leading byte is
    /// zero).
    pub fn next_tlv(&mut self) -> CryptoResult<(u8, &'a [u8])> {
        if self.data.len() < 2 {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::UnexpectedEof,
            ));
        }
        let tag = self.data[0];
        let b1 = self.data[1] as usize;
        let (len_len, len) = if b1 < 0x80 {
            (1, b1)
        } else {
            let n = b1 & 0x7f;
            if n == 0 || n > 4 || self.data.len() < 2 + n {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::InvalidLength,
                ));
            }
            // DER forbids a leading 0x00 in the length (non-minimal long form).
            if self.data[2] == 0 {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::NonCanonical,
                ));
            }
            let mut v = 0usize;
            for i in 0..n {
                v = (v << 8) | self.data[2 + i] as usize;
            }
            // Long form is illegal when the short form would have fit.
            if v < 0x80 {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::NonCanonical,
                ));
            }
            (1 + n, v)
        };
        let start = 1 + len_len;
        let end = start.checked_add(len).ok_or(CryptoError::Asn1Error(
            crate::error::Asn1Error::UnexpectedEof,
        ))?;
        if self.data.len() < end {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::UnexpectedEof,
            ));
        }
        let content = &self.data[start..end];
        self.data = &self.data[end..];
        Ok((tag, content))
    }

    /// Read a SEQUENCE and return a sub-parser over its content.
    pub fn read_sequence(&mut self) -> CryptoResult<Parser<'a>> {
        let (tag, content) = self.next_tlv()?;
        if tag != 0x30 {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::UnexpectedTag,
            ));
        }
        Ok(Parser { data: content })
    }

    /// Read an INTEGER and return its big-endian magnitude.
    pub fn read_integer(&mut self) -> CryptoResult<Vec<u8>> {
        self.read_integer_of_tag(0x02)
    }

    /// Read a TLV with the given tag and return its content.
    ///
    /// INTEGER contents (`expect == 0x02`) must be non-empty, non-negative,
    /// and minimal: a leading `0x00` is accepted only when the next byte has
    /// its high bit set.
    pub fn read_integer_of_tag(&mut self, expect: u8) -> CryptoResult<Vec<u8>> {
        let (tag, content) = self.next_tlv()?;
        if tag != expect {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::UnexpectedTag,
            ));
        }
        if expect == 0x02 {
            if content.is_empty() {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::InvalidInteger,
                ));
            }
            if content[0] & 0x80 != 0 {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::InvalidInteger,
                ));
            }
            if content.len() > 1 && content[0] == 0x00 && content[1] & 0x80 == 0 {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::NonCanonical,
                ));
            }
        }
        Ok(content.to_vec())
    }
}

/// RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
pub fn rsa_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut body = encode_integer(n);
    body.extend(encode_integer(e));
    let out = encode_tlv(0x30, &body);
    body.zeroize();
    out
}

/// RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dp, dq, qinv }
#[allow(clippy::too_many_arguments)]
pub fn rsa_private_key_der(
    n: &[u8],
    e: &[u8],
    d: &[u8],
    p: &[u8],
    q: &[u8],
    dp: &[u8],
    dq: &[u8],
    qinv: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut body = encode_integer(&[0]);
    for part in [n, e, d, p, q, dp, dq, qinv] {
        body.extend(encode_integer(part));
    }
    let out = encode_tlv(0x30, &body);
    body.zeroize();
    Zeroizing::new(out)
}

/// Parses a PKCS#1 `RSAPublicKey` DER structure into big-endian `(n, e)` byte vectors.
pub fn parse_rsa_public_key(der: &[u8]) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    let mut top = Parser::new(der);
    let mut seq = top.read_sequence()?;
    if !top.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    let n = seq.read_integer()?;
    let e = seq.read_integer()?;
    if !seq.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    Ok((n, e))
}

/// Parses a PKCS#1 `RSAPrivateKey` DER structure into big-endian `(n, e, d, p, q, dp, dq, qinv)` byte vectors.
#[allow(clippy::type_complexity)]
pub fn parse_rsa_private_key(der: &[u8]) -> CryptoResult<RsaPrivateComponents> {
    let mut top = Parser::new(der);
    let mut seq = top.read_sequence()?;
    if !top.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    let version = Scrub::new(seq.read_integer()?);
    if version.0 != [0] {
        return Err(CryptoError::Asn1Error(crate::error::Asn1Error::Other(
            "der: unsupported rsa key version",
        )));
    }
    let n = Scrub::new(seq.read_integer()?);
    let e = Scrub::new(seq.read_integer()?);
    let d = Scrub::new(seq.read_integer()?);
    let p = Scrub::new(seq.read_integer()?);
    let q = Scrub::new(seq.read_integer()?);
    let dp = Scrub::new(seq.read_integer()?);
    let dq = Scrub::new(seq.read_integer()?);
    let qinv = Scrub::new(seq.read_integer()?);
    if !seq.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    Ok((
        n.into_vec(),
        e.into_vec(),
        d.into_vec(),
        p.into_vec(),
        q.into_vec(),
        dp.into_vec(),
        dq.into_vec(),
        qinv.into_vec(),
    ))
}

/// Unwrap a PKCS#8 PrivateKeyInfo (RFC 5958) carrying an RSA key and
/// return the inner PKCS#1 RSAPrivateKey parse.
///
/// PrivateKeyInfo ::= SEQUENCE {
///     version INTEGER (0),
///     privateKeyAlgorithm AlgorithmIdentifier (rsaEncryption),
///     privateKey OCTET STRING }  -- contains RSAPrivateKey
///
/// `AlgorithmIdentifier` may omit parameters or carry a DER NULL, which is
/// how OpenSSL encodes `rsaEncryption`. Any other parameter, or bytes after
/// the octet string, is rejected.
pub fn parse_pkcs8_rsa_private_key(der: &[u8]) -> CryptoResult<RsaPrivateComponents> {
    let mut top = Parser::new(der);
    let mut seq = top.read_sequence()?;
    if !top.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    let version = Scrub::new(seq.read_integer()?);
    if version.0 != [0] {
        return Err(CryptoError::Asn1Error(crate::error::Asn1Error::Other(
            "der: unsupported pkcs8 version",
        )));
    }
    let (tag, alg) = seq.next_tlv()?;
    if tag != 0x30 {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::UnexpectedTag,
        ));
    }
    let mut alg_parser = Parser::new(alg);
    let oid = alg_parser.read_integer_of_tag(0x06)?;
    // rsaEncryption = 1.2.840.113549.1.1.1
    if oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
        return Err(CryptoError::Asn1Error(crate::error::Asn1Error::Other(
            "der: not an rsa key",
        )));
    }
    if !alg_parser.is_empty() {
        let (ptag, params) = alg_parser.next_tlv()?;
        if ptag != 0x05 || !params.is_empty() || !alg_parser.is_empty() {
            return Err(CryptoError::Asn1Error(crate::error::Asn1Error::Other(
                "der: bad algorithm parameters",
            )));
        }
    }
    let (tag, key) = seq.next_tlv()?;
    if tag != 0x04 {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::UnexpectedTag,
        ));
    }
    if !seq.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    parse_rsa_private_key(key)
}
