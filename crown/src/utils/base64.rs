//! Internal Base64 codecs (RFC 4648 standard padded and custom-alphabet unpadded).
//!
//! Centralizes Base64 encoding and decoding across PEM (`asn1::pem`, `x509`)
//! and password hashing (`password_hash::bcrypt`) without pulling in external
//! Base64 crate dependencies.

use alloc::string::String;
use alloc::vec::Vec;

/// RFC 4648 §4 standard Base64 alphabet (`A-Z`, `a-z`, `0-9`, `+`, `/`).
#[allow(dead_code)]
pub(crate) const STANDARD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// OpenBSD bcrypt Base64 alphabet (`./A-Za-z0-9`).
pub(crate) const BCRYPT_ALPHABET: &[u8; 64] =
    b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const INVALID_SEXTET: u8 = 0xFF;

const fn build_decode_table(alphabet: &[u8; 64]) -> [u8; 256] {
    let mut table = [INVALID_SEXTET; 256];
    let mut i = 0usize;
    while i < 64 {
        table[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    table
}

#[allow(dead_code)]
const STANDARD_DECODE_TABLE: [u8; 256] = build_decode_table(STANDARD_ALPHABET);
const BCRYPT_DECODE_TABLE: [u8; 256] = build_decode_table(BCRYPT_ALPHABET);

/// Failure kind returned by internal Base64 decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base64DecodeError {
    /// Non-`=` character encountered after `=` padding.
    DataAfterPadding,
    /// Input byte outside the configured 64-character alphabet.
    InvalidCharacter,
    /// Truncated quantum, invalid padding count, or non-zero unused trailing bits.
    InvalidLength,
}

/// Encode `data` using `alphabet`, optionally appending `=` padding to 4-byte quanta.
pub(crate) fn encode_with_alphabet(data: &[u8], alphabet: &[u8; 64], pad: bool) -> Vec<u8> {
    let cap = if pad {
        data.len().div_ceil(3) * 4
    } else {
        let full = (data.len() / 3) * 4;
        let rem = match data.len() % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        full + rem
    };
    let mut out = Vec::with_capacity(cap);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[(triple >> 18) as usize & 0x3f]);
        out.push(alphabet[(triple >> 12) as usize & 0x3f]);
        if chunk.len() > 1 {
            out.push(alphabet[(triple >> 6) as usize & 0x3f]);
        } else if pad {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[triple as usize & 0x3f]);
        } else if pad {
            out.push(b'=');
        }
    }
    out
}

/// Decode `src` using `table`.
///
/// - When `pad == true`, canonical `=` padding to a 4-character quantum is
///   required and non-canonical trailing bits are rejected.
/// - When `pad == false`, `=` is rejected as an invalid character, 1-character
///   trailing remainders (`len % 4 == 1`) are rejected, and non-zero trailing
///   padding bits are rejected.
fn decode_with_table(
    src: &[u8],
    table: &[u8; 256],
    pad: bool,
) -> Result<Vec<u8>, Base64DecodeError> {
    let mut out = Vec::with_capacity((src.len() / 4) * 3 + 2);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut padding = 0usize;

    for &c in src {
        if pad && c == b'=' {
            padding += 1;
            continue;
        }
        if padding != 0 {
            return Err(Base64DecodeError::DataAfterPadding);
        }
        let sextet = table[c as usize];
        if sextet == INVALID_SEXTET {
            return Err(Base64DecodeError::InvalidCharacter);
        }
        acc = (acc << 6) | u32::from(sextet);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }

    let bad_trailing_bits = bits >= 6 || (acc & ((1u32 << bits) - 1)) != 0;
    let bad_padding = if pad {
        padding > 2 || (padding > 0 && bits != (padding as u32) * 2) || (padding == 0 && bits != 0)
    } else {
        false
    };

    if bad_trailing_bits || bad_padding {
        return Err(Base64DecodeError::InvalidLength);
    }
    Ok(out)
}

/// Encode `data` as standard RFC 4648 padded Base64 text.
#[allow(dead_code)]
pub fn encode_standard(data: &[u8]) -> String {
    let bytes = encode_with_alphabet(data, STANDARD_ALPHABET, true);
    // `STANDARD_ALPHABET` and `=` are pure ASCII, so UTF-8 conversion is infallible.
    String::from_utf8(bytes).expect("standard Base64 alphabet is valid ASCII")
}

/// Decode standard RFC 4648 padded Base64 (whitespace must already be stripped).
#[allow(dead_code)]
pub fn decode_standard_padded(src: &[u8]) -> Result<Vec<u8>, Base64DecodeError> {
    decode_with_table(src, &STANDARD_DECODE_TABLE, true)
}

/// Encode `data` with the unpadded bcrypt Base64 alphabet.
#[allow(dead_code)]
pub(crate) fn encode_bcrypt(data: &[u8]) -> Vec<u8> {
    encode_with_alphabet(data, BCRYPT_ALPHABET, false)
}

/// Decode unpadded bcrypt Base64 bytes.
#[allow(dead_code)]
pub(crate) fn decode_bcrypt(src: &[u8]) -> Result<Vec<u8>, Base64DecodeError> {
    decode_with_table(src, &BCRYPT_DECODE_TABLE, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_padded_roundtrip_and_strict_padding() {
        assert_eq!(encode_standard(b""), "");
        assert_eq!(encode_standard(b"f"), "Zg==");
        assert_eq!(encode_standard(b"fo"), "Zm8=");
        assert_eq!(encode_standard(b"foo"), "Zm9v");
        assert_eq!(encode_standard(b"foobar"), "Zm9vYmFy");

        for len in 0..=65usize {
            let input: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = encode_standard(&input);
            assert_eq!(decode_standard_padded(enc.as_bytes()).unwrap(), input);
        }

        // Unpadded, over-padded, non-canonical trailing bits, and data after padding fail.
        assert_eq!(
            decode_standard_padded(b"Zg"),
            Err(Base64DecodeError::InvalidLength)
        );
        assert_eq!(
            decode_standard_padded(b"Zg="),
            Err(Base64DecodeError::InvalidLength)
        );
        assert_eq!(
            decode_standard_padded(b"AB=="),
            Err(Base64DecodeError::InvalidLength)
        );
        assert_eq!(
            decode_standard_padded(b"AA=A"),
            Err(Base64DecodeError::DataAfterPadding)
        );
        assert_eq!(
            decode_standard_padded(b"AA?="),
            Err(Base64DecodeError::InvalidCharacter)
        );
    }

    #[test]
    fn bcrypt_unpadded_roundtrip_and_canonical_rejection() {
        for len in 0..=48usize {
            let input: Vec<u8> = (0..len).map(|i| (i * 53 + 7) as u8).collect();
            let enc = encode_bcrypt(&input);
            assert_eq!(decode_bcrypt(&enc).unwrap(), input);
        }

        // '=' padding is rejected in unpadded bcrypt mode.
        assert_eq!(
            decode_bcrypt(b"../="),
            Err(Base64DecodeError::InvalidCharacter)
        );
        // Single dangling sextet (`len % 4 == 1`) is rejected.
        assert_eq!(decode_bcrypt(b"."), Err(Base64DecodeError::InvalidLength));
        // Non-zero trailing bits in a 2-char quantum (second symbol '/' = 1 != 0 mod 16).
        assert_eq!(decode_bcrypt(b"./"), Err(Base64DecodeError::InvalidLength));
    }
}
