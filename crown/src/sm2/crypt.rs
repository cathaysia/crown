//! SM2 public-key encryption (GB/T 32918.4-2016 / GM/T 0003.4).
//!
//! Construction over the SM2-P-256 curve with SM3 as both the KDF and the
//! digest:
//!
//! * `C1 = [k]G` (the ephemeral point),
//! * `(x2, y2) = [k]P` (the shared point),
//! * t = KDF(x2 || y2, len(M)) — ANSI X9.63 with SM3, counter from 1,
//! * C2 = M ⊕ t (all-zero KDF output restarts with a fresh k),
//! * C3 = SM3(x2 || M || y2).
//!
//! Public-key encryption on SM2-P-256 is exposed via
//! [`crate::sm2::Sm2PublicKey::encrypt`]/[`crate::sm2::Sm2PrivateKey::decrypt`]
//! (DER form `SEQUENCE { C1x, C1y, C3, C2 }`, OpenSSL-compatible) and
//! [`crate::sm2::Sm2PublicKey::encrypt_raw`]/[`crate::sm2::Sm2PrivateKey::decrypt_raw`]
//! (raw wire form `04 || x1 || y1 || C3 || C2`, C1C3C2 order).
//!
//! This module also provides [`Sm2Ciphertext`] wire conversion helpers
//! ([`parse_raw`], [`to_raw`], [`to_der`]). Note that the GB/T 32918.4-2016
//! and GB/T 32918.3-2016 worked examples use the example curve of
//! GB/T 32918.1-2016 annex A (a different 256-bit curve), not SM2-P-256.

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::Hash;
use crate::internal::ec::field::{self, AffinePoint, Limbs, StaticCurve};
use crate::rng::CryptoRng;
use crate::sm2::sample_k;

use alloc::vec;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const C3_LEN: usize = 32;
const MAX_KDF_LEN: usize = 1 << 30;

/// KDF output of exactly `msg_len` bytes using streaming SM3 (ANSI X9.63),
/// or `None` when the mask is all zeros (caller restarts with a fresh k,
/// GB/T 32918.4 step C5).
fn kdf_mask(x2: &[u8; 32], y2: &[u8; 32], msg_len: usize) -> CryptoResult<Option<Vec<u8>>> {
    if msg_len == 0 {
        return Ok(Some(Vec::new()));
    }
    if msg_len > MAX_KDF_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut mask = Zeroizing::new(vec![0u8; msg_len]);
    let mut counter = 1u32;
    let mut off = 0usize;
    while off < msg_len {
        let mut h = crate::hash::sm3::new_sm3();
        h.update(x2);
        h.update(y2);
        h.update(&counter.to_be_bytes());
        let block = Zeroizing::new(h.finalize());
        let take = (msg_len - off).min(block.len());
        mask[off..off + take].copy_from_slice(&block[..take]);
        off += take;
        counter = counter.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
    }
    let mut acc = 0u8;
    for &b in mask.iter() {
        acc |= b;
    }
    if bool::from(acc.ct_eq(&0)) {
        return Ok(None);
    }
    Ok(Some(core::mem::take(&mut *mask)))
}

/// Streaming `C3 = SM3(x2 || M || y2)`.
fn compute_c3(x2: &[u8; 32], msg: &[u8], y2: &[u8; 32]) -> [u8; C3_LEN] {
    let mut h = crate::hash::sm3::new_sm3();
    h.update(x2);
    h.update(msg);
    h.update(y2);
    h.finalize()
}

/// XOR `msg` with the KDF mask.
fn xor_mask(msg: &[u8], mask: &[u8]) -> Vec<u8> {
    msg.iter().zip(mask).map(|(a, b)| a ^ b).collect()
}

/// Encrypt with the raw wire form `04 || x1 || y1 || C3 || C2`.
pub(crate) fn encrypt_raw(
    c: &StaticCurve,
    pub_key: &AffinePoint,
    msg: &[u8],
    rng: &mut impl CryptoRng,
) -> CryptoResult<Vec<u8>> {
    if pub_key.is_infinity() || !field::is_on_curve(c, pub_key) {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::PointNotOnCurve,
        ));
    }
    for _ in 0..128 {
        let mut k = sample_k(&c.scalar, rng)?;
        let c1 = field::scalar_mul_base(c, &k);
        let mut kp = field::scalar_mul(c, pub_key, &k);
        k.zeroize();
        if kp.is_infinity() {
            kp.zeroize();
            continue;
        }
        let mut x2 = Zeroizing::new([0u8; 32]);
        let mut y2 = Zeroizing::new([0u8; 32]);
        field::to_be_bytes_padded(&kp.x, &mut *x2);
        field::to_be_bytes_padded(&kp.y, &mut *y2);
        kp.zeroize();
        let Some(mask) = kdf_mask(&x2, &y2, msg.len())? else {
            continue;
        };
        let mask = Zeroizing::new(mask);
        let c3 = compute_c3(&x2, msg, &y2);
        let mut out = Vec::with_capacity(1 + 64 + C3_LEN + msg.len());
        let mut c1_bytes = [0u8; 65];
        field::encode_uncompressed(c, &c1, &mut c1_bytes)?;
        out.extend_from_slice(&c1_bytes);
        out.extend_from_slice(&c3);
        out.extend_from_slice(&xor_mask(msg, &mask));
        return Ok(out);
    }
    Err(CryptoError::InvalidParameter(
        crate::error::ParameterError::InvalidValue,
    ))
}

/// Decrypt the raw wire form produced by [`encrypt_raw`].
pub(crate) fn decrypt_raw(c: &StaticCurve, d: &Limbs, ct: &[u8]) -> CryptoResult<Vec<u8>> {
    if ct.len() < 1 + 64 + C3_LEN {
        return Err(CryptoError::InvalidLength);
    }
    if ct[0] != 0x04 {
        return Err(CryptoError::DecryptionFailed);
    }
    let c1 = field::decode_strict_uncompressed(c, &ct[..65])
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let c3 = &ct[65..65 + C3_LEN];
    let c2 = &ct[65 + C3_LEN..];

    let mut d_mod = field::sc_reduce_limbs(d, &c.scalar);
    let mut shared = field::scalar_mul(c, &c1, &d_mod);
    d_mod.zeroize();
    if shared.is_infinity() {
        shared.zeroize();
        return Err(CryptoError::DecryptionFailed);
    }
    let mut x2 = Zeroizing::new([0u8; 32]);
    let mut y2 = Zeroizing::new([0u8; 32]);
    field::to_be_bytes_padded(&shared.x, &mut *x2);
    field::to_be_bytes_padded(&shared.y, &mut *y2);
    shared.zeroize();
    let Some(mask) = kdf_mask(&x2, &y2, c2.len())? else {
        return Err(CryptoError::AuthenticationFailed);
    };
    let mask = Zeroizing::new(mask);
    let mut pt = Zeroizing::new(xor_mask(c2, &mask));

    let expected = compute_c3(&x2, &pt, &y2);
    if !crate::utils::subtle::constant_time_eq(c3, &expected) {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(core::mem::take(&mut *pt))
}

/// Encrypt with the DER form OpenSSL produces:
/// `SEQUENCE { C1x INTEGER, C1y INTEGER, C3 OCTET STRING, C2 OCTET STRING }`.
pub(crate) fn encrypt(
    c: &StaticCurve,
    pub_key: &AffinePoint,
    msg: &[u8],
    rng: &mut impl CryptoRng,
) -> CryptoResult<Vec<u8>> {
    let raw = encrypt_raw(c, pub_key, msg, rng)?;
    let mut inner = Vec::with_capacity(raw.len());
    // x1 || y1 are each 32 bytes starting after the 0x04 marker.
    inner.extend_from_slice(&crate::rsa::der::encode_integer(&raw[1..33]));
    inner.extend_from_slice(&crate::rsa::der::encode_integer(&raw[33..65]));
    inner.extend_from_slice(&encode_octet_string(&raw[65..65 + C3_LEN]));
    inner.extend_from_slice(&encode_octet_string(&raw[65 + C3_LEN..]));
    Ok(encode_sequence(&inner))
}

/// Decrypt the DER form consumed by OpenSSL.
pub(crate) fn decrypt(c: &StaticCurve, d: &Limbs, ct: &[u8]) -> CryptoResult<Vec<u8>> {
    let mut top = crate::rsa::der::Parser::new(ct);
    let mut seq = top
        .read_sequence()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    if !top.is_empty() {
        return Err(CryptoError::DecryptionFailed);
    }
    let x1 = seq
        .read_integer()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let y1 = seq
        .read_integer()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let (tag, c3) = seq.next_tlv().map_err(|_| CryptoError::DecryptionFailed)?;
    if tag != 0x04 {
        return Err(CryptoError::DecryptionFailed);
    }
    let (tag, c2) = seq.next_tlv().map_err(|_| CryptoError::DecryptionFailed)?;
    if tag != 0x04 {
        return Err(CryptoError::DecryptionFailed);
    }
    if !seq.is_empty() {
        return Err(CryptoError::DecryptionFailed);
    }
    let x1 = strip_leading_zero(&x1)?;
    let y1 = strip_leading_zero(&y1)?;
    if x1.len() > 32 || y1.len() > 32 {
        return Err(CryptoError::DecryptionFailed);
    }
    let mut raw = Vec::with_capacity(1 + 64 + c3.len() + c2.len());
    raw.push(0x04);
    // Right-align the INTEGER contents to the 32-byte field size.
    raw.resize(raw.len() + 32 - x1.len(), 0);
    raw.extend_from_slice(x1);
    raw.resize(raw.len() + 32 - y1.len(), 0);
    raw.extend_from_slice(y1);
    if c3.len() != C3_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    raw.extend_from_slice(c3);
    raw.extend_from_slice(c2);
    decrypt_raw(c, d, &raw)
}

/// DER INTEGER contents may carry a leading zero for the sign bit.
fn strip_leading_zero(v: &[u8]) -> CryptoResult<&[u8]> {
    if v.is_empty() || (v[0] & 0x80) != 0 {
        return Err(CryptoError::DecryptionFailed);
    }
    if v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
        return Err(CryptoError::DecryptionFailed);
    }
    let start = usize::from(v.len() > 1 && v[0] == 0 && v[1] & 0x80 != 0);
    Ok(&v[start..])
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

fn encode_sequence(content: &[u8]) -> Vec<u8> {
    encode_tlv(0x30, content)
}

fn encode_octet_string(content: &[u8]) -> Vec<u8> {
    encode_tlv(0x04, content)
}

/// A ciphertext split into its components (C1C3C2 layout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sm2Ciphertext {
    /// Ephemeral curve point `C1 = (x1 || y1)` (64 bytes, uncompressed coordinates without `0x04` prefix).
    pub c1: [u8; 64],
    /// SM3 integrity digest `C3 = SM3(x2 || M || y2)` (32 bytes).
    pub c3: [u8; C3_LEN],
    /// Keystream-encrypted payload `C2`.
    pub c2: Vec<u8>,
}

/// Parse the raw wire form into components.
pub fn parse_raw(ct: &[u8]) -> CryptoResult<Sm2Ciphertext> {
    if ct.len() < 1 + 64 + C3_LEN || ct[0] != 0x04 {
        return Err(CryptoError::InvalidLength);
    }
    let mut c1 = [0u8; 64];
    c1.copy_from_slice(&ct[1..65]);
    let mut c3 = [0u8; C3_LEN];
    c3.copy_from_slice(&ct[65..65 + C3_LEN]);
    Ok(Sm2Ciphertext {
        c1,
        c3,
        c2: ct[65 + C3_LEN..].to_vec(),
    })
}

/// Reassemble the raw wire form from components.
pub fn to_raw(ct: &Sm2Ciphertext) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 64 + C3_LEN + ct.c2.len());
    out.push(0x04);
    out.extend_from_slice(&ct.c1);
    out.extend_from_slice(&ct.c3);
    out.extend_from_slice(&ct.c2);
    out
}

/// Serialize components to the OpenSSL-compatible DER form.
#[must_use]
pub fn to_der(ct: &Sm2Ciphertext) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&crate::rsa::der::encode_integer(&ct.c1[..32]));
    inner.extend_from_slice(&crate::rsa::der::encode_integer(&ct.c1[32..]));
    inner.extend_from_slice(&encode_octet_string(&ct.c3));
    inner.extend_from_slice(&encode_octet_string(&ct.c2));
    encode_sequence(&inner)
}

#[cfg(test)]
mod tests;
