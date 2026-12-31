//! ECDSA over P-256 / P-384 / P-521 (FIPS 186-4 / RFC 6979).
//!
//! Signature is represented by [`EcdsaSignature`] (`(r, s)` with raw FIPS 186-4
//! semantics — low-`s` normalization is not forced) and supports ASN.1 DER
//! ([`EcdsaSignature::to_der_into`] / [`EcdsaSignature::from_der`]) and
//! fixed-width IEEE P1363 encoding ([`EcdsaSignature::to_fixed_bytes_into`] /
//! [`EcdsaSignature::from_fixed_bytes`]).
//!
//! Randomized signing draws nonces from a caller-supplied [`CryptoRng`] via
//! [`EcdsaPrivateKey::sign`] and [`EcdsaPrivateKey::sign_prehash`];
//! deterministic RFC 6979 signing is built in via
//! [`EcdsaPrivateKey::sign_deterministic`] and
//! [`EcdsaPrivateKey::sign_prehash_deterministic`].
//!
//! All core key, signing, verification, and encoding operations run on the
//! stack with zero heap allocations (`no_std` without `alloc`).

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha256::sum256;
use crate::hash::sha512::{sum384, sum512};
use crate::hash::Hash;
use crate::internal::ec::field::{
    self, AffinePoint, Limbs, ModParams, StaticCurve, MAX_DER_SIG_LEN, MAX_FIELD_BYTES, MAX_LIMBS,
};
use crate::mac::hmac::{MaybeMarshalable, HMAC};
use crate::rng::CryptoRng;

pub use crate::internal::ec::CurveId;

#[cfg(feature = "alloc")]
use crate::internal::bn::Bn;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Hash algorithm used to digest the message before signing/verifying.
/// Mirrors the digest set OpenSSL's default provider registers for
/// ECDSA/DSA signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DigestId {
    /// SHA-1 digest.
    Sha1,
    /// SHA-224 digest.
    Sha224,
    /// SHA-256 digest.
    Sha256,
    /// SHA-384 digest.
    Sha384,
    /// SHA-512 digest.
    Sha512,
    /// SHA3-224 digest.
    Sha3_224,
    /// SHA3-256 digest.
    Sha3_256,
    /// SHA3-384 digest.
    Sha3_384,
    /// SHA3-512 digest.
    Sha3_512,
    /// ShangMi SM3 digest.
    Sm3,
    /// RIPEMD-160 digest.
    Ripemd160,
}

/// Compute the digest of `msg` under `id` into a stack buffer, returning
/// `(buf, len)` with zero heap allocation.
fn digest_stack(id: DigestId, msg: &[u8]) -> ([u8; 64], usize) {
    let mut out = [0u8; 64];
    let len = match id {
        DigestId::Sha1 => {
            let h = crate::hash::sha1::sum(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha224 => {
            let h = crate::hash::sha256::sum224(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha256 => {
            let h = sum256(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha384 => {
            let h = sum384(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha512 => {
            let h = sum512(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha3_224 => {
            let h = crate::hash::sha3::sum224(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha3_256 => {
            let h = crate::hash::sha3::sum256(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha3_384 => {
            let h = crate::hash::sha3::sum384(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sha3_512 => {
            let h = crate::hash::sha3::sum512(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Sm3 => {
            let h = crate::hash::sm3::sum_sm3(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
        DigestId::Ripemd160 => {
            let h = crate::hash::ripemd160::sum_ripemd160(msg);
            out[..h.len()].copy_from_slice(&h);
            h.len()
        }
    };
    (out, len)
}

/// Compute the digest of `msg` under `id`.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn digest(id: DigestId, msg: &[u8]) -> Vec<u8> {
    let (buf, len) = digest_stack(id, msg);
    buf[..len].to_vec()
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// An ECDSA signature `(r, s)` with non-zero components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdsaSignature {
    r: Limbs,
    s: Limbs,
}

impl core::hash::Hash for EcdsaSignature {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.r.hash(state);
        self.s.hash(state);
    }
}

impl EcdsaSignature {
    /// Construct a signature from big-endian `r` and `s` component byte slices.
    /// Rejects empty, zero, or oversized (`> 66` significant bytes) components.
    pub fn from_components(r: &[u8], s: &[u8]) -> CryptoResult<Self> {
        if r.is_empty() || s.is_empty() {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::InvalidEncoding,
            ));
        }
        let r_trim = trim_leading_zeros(r);
        let s_trim = trim_leading_zeros(s);
        if r_trim.is_empty() || s_trim.is_empty() {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::OutOfRange,
            ));
        }
        if r_trim.len() > MAX_FIELD_BYTES || s_trim.len() > MAX_FIELD_BYTES {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::OutOfRange,
            ));
        }
        Ok(Self {
            r: field::from_be_bytes(r_trim, MAX_FIELD_BYTES),
            s: field::from_be_bytes(s_trim, MAX_FIELD_BYTES),
        })
    }

    pub(crate) fn from_limbs(r: Limbs, s: Limbs) -> CryptoResult<Self> {
        if bool::from(field::limbs_is_zero(&r, MAX_LIMBS) | field::limbs_is_zero(&s, MAX_LIMBS)) {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::OutOfRange,
            ));
        }
        if field::limbs_byte_len(&r) > MAX_FIELD_BYTES
            || field::limbs_byte_len(&s) > MAX_FIELD_BYTES
        {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::OutOfRange,
            ));
        }
        Ok(Self { r, s })
    }

    /// Minimal big-endian byte representation of `r`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn r_bytes(&self) -> Vec<u8> {
        let mut buf = [0u8; MAX_LIMBS * 8];
        field::to_minimal_be_slice(&self.r, &mut buf).to_vec()
    }

    /// Minimal big-endian byte representation of `s`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn s_bytes(&self) -> Vec<u8> {
        let mut buf = [0u8; MAX_LIMBS * 8];
        field::to_minimal_be_slice(&self.s, &mut buf).to_vec()
    }

    /// Encode as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` into `out`,
    /// returning the number of bytes written (at most 141 bytes for P-521).
    pub fn to_der_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let mut tmp = [0u8; MAX_DER_SIG_LEN];
        let len = field::encode_der_sig_stack(&self.r, &self.s, MAX_FIELD_BYTES, &mut tmp);
        if out.len() < len {
            return Err(CryptoError::BufferTooSmall);
        }
        out[..len].copy_from_slice(&tmp[..len]);
        Ok(len)
    }

    /// Encode as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        let mut tmp = [0u8; MAX_DER_SIG_LEN];
        let len = field::encode_der_sig_stack(&self.r, &self.s, MAX_FIELD_BYTES, &mut tmp);
        tmp[..len].to_vec()
    }

    /// Decode from canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`,
    /// rejecting zero `r` or `s`.
    pub fn from_der(der: &[u8]) -> CryptoResult<Self> {
        let (r, s) = field::decode_der_sig_stack(der, MAX_FIELD_BYTES)?;
        Self::from_limbs(r, s)
    }

    /// Encode as fixed-width `r || s` (IEEE P1363) into `out`, each padded to
    /// `curve_id.field_bytes()`, returning `2 * curve_id.field_bytes()`.
    pub fn to_fixed_bytes_into(&self, curve_id: CurveId, out: &mut [u8]) -> CryptoResult<usize> {
        let width = curve_id.field_bytes();
        if field::limbs_byte_len(&self.r) > width || field::limbs_byte_len(&self.s) > width {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::OutOfRange,
            ));
        }
        let total = 2 * width;
        if out.len() < total {
            return Err(CryptoError::BufferTooSmall);
        }
        field::to_be_bytes_padded(&self.r, &mut out[..width]);
        field::to_be_bytes_padded(&self.s, &mut out[width..total]);
        Ok(total)
    }

    /// Encode as fixed-width `r || s` (IEEE P1363), each padded to
    /// `curve_id.field_bytes()`. Returns an error if `r` or `s` exceeds the
    /// curve's field width.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn to_fixed_bytes(&self, curve_id: CurveId) -> CryptoResult<Vec<u8>> {
        let width = curve_id.field_bytes();
        let mut out = vec![0u8; 2 * width];
        self.to_fixed_bytes_into(curve_id, &mut out)?;
        Ok(out)
    }

    /// Decode from fixed-width `r || s` (exact length `2 * curve_id.field_bytes()`),
    /// rejecting zero `r` or `s`.
    pub fn from_fixed_bytes(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Self> {
        let width = curve_id.field_bytes();
        if bytes.len() != 2 * width {
            return Err(CryptoError::InvalidLength);
        }
        let r = field::from_be_bytes(&bytes[..width], width);
        let s = field::from_be_bytes(&bytes[width..], width);
        Self::from_limbs(r, s)
    }
}

/// Validated ECDSA public key bound to a [`CurveId`].
#[derive(Clone, PartialEq, Eq)]
pub struct EcdsaPublicKey {
    curve: CurveId,
    point: AffinePoint,
}

impl core::hash::Hash for EcdsaPublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.curve.hash(state);
        self.point.x.hash(state);
        self.point.y.hash(state);
        self.point.infinity.hash(state);
    }
}

impl core::fmt::Debug for EcdsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdsaPublicKey")
            .field("curve", &self.curve)
            .finish_non_exhaustive()
    }
}

impl EcdsaPublicKey {
    /// Curve identifier bound to this public key.
    pub const fn curve(&self) -> CurveId {
        self.curve
    }

    /// Decode a strict SEC1 point on `curve_id` in either uncompressed
    /// (`0x04 || x || y`) or compressed (`0x02`/`0x03 || x`) form, rejecting
    /// infinity, non-canonical coordinates (`>= p`), quadratic non-residues,
    /// and off-curve points.
    pub fn from_sec1_bytes(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Self> {
        let c = field::curve_for(curve_id);
        let point = field::decode_strict_sec1(c, bytes)?;
        Ok(Self {
            curve: curve_id,
            point,
        })
    }

    /// Encode this public key in uncompressed SEC1 form (`0x04 || x || y`) into `out`,
    /// returning the number of bytes written (`1 + 2 * self.curve().field_bytes()`).
    pub fn to_sec1_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        field::encode_uncompressed(field::curve_for(self.curve), &self.point, out)
    }

    /// Encode this public key in uncompressed SEC1 form (`0x04 || x || y`).
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn to_sec1_bytes(&self) -> Vec<u8> {
        let width = self.curve.field_bytes();
        let mut out = vec![0u8; 1 + 2 * width];
        let written = self
            .to_sec1_into(&mut out)
            .expect("validated public key fits uncompressed SEC1 width");
        debug_assert_eq!(written, out.len());
        out
    }

    #[cfg(test)]
    pub(crate) fn from_affine(curve_id: CurveId, point: AffinePoint) -> CryptoResult<Self> {
        let c = field::curve_for(curve_id);
        if point.is_infinity() {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::IdentityPoint,
            ));
        }
        let s = c.field.limbs;
        if !bool::from(
            field::limbs_lt_canonical(&point.x, &c.field.m, s)
                & field::limbs_lt_canonical(&point.y, &c.field.m, s),
        ) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        if !field::is_on_curve(c, &point) {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::PointNotOnCurve,
            ));
        }
        Ok(Self {
            curve: curve_id,
            point,
        })
    }

    /// Verify `sig` over `msg` hashed with `digest_id`.
    ///
    /// # Errors
    ///
    /// Returns `Err(CryptoError::AuthenticationFailed)` if the signature is invalid.
    pub fn verify(
        &self,
        digest_id: DigestId,
        msg: &[u8],
        sig: &EcdsaSignature,
    ) -> CryptoResult<()> {
        let (buf, len) = digest_stack(digest_id, msg);
        self.verify_prehash(&buf[..len], sig)
    }

    /// Verify `sig` over an already-computed `digest_bytes`.
    ///
    /// # Errors
    ///
    /// Returns `Err(CryptoError::AuthenticationFailed)` if the signature is invalid.
    pub fn verify_prehash(&self, digest_bytes: &[u8], sig: &EcdsaSignature) -> CryptoResult<()> {
        let c = field::curve_for(self.curve);
        let ns = c.scalar.limbs;
        if self.point.is_infinity() || !field::is_on_curve(c, &self.point) {
            return Err(CryptoError::AuthenticationFailed);
        }
        if !bool::from(
            field::limbs_in_range_1_to(&sig.r, &c.scalar.m, ns)
                & field::limbs_in_range_1_to(&sig.s, &c.scalar.m, ns),
        ) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let e = field::ecdsa_bits2int_mod(digest_bytes, &c.scalar);

        let w = field::sc_inv_ct(&sig.s, c);
        if bool::from(field::limbs_is_zero(&w, ns)) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let u1 = field::sc_mul(&e, &w, c);
        let u2 = field::sc_mul(&sig.r, &w, c);

        let p1 = field::scalar_mul_base(c, &u1);
        let p2 = field::scalar_mul(c, &self.point, &u2);
        let x = field::point_add_affine(c, &p1, &p2);
        if x.is_infinity() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let v = field::sc_reduce_limbs(&x.x, &c.scalar);
        if bool::from(field::limbs_eq(&v, &sig.r, ns)) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

/// Validated ECDSA private key bound to a [`CurveId`] (`1 <= scalar < n`).
///
/// Redacts the secret scalar in [`core::fmt::Debug`], compares in constant time,
/// and zeroizes the scalar on [`Drop`].
#[derive(Clone)]
pub struct EcdsaPrivateKey {
    curve: CurveId,
    d: Limbs,
}

impl core::fmt::Debug for EcdsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdsaPrivateKey")
            .field("curve", &self.curve)
            .finish_non_exhaustive()
    }
}

impl Drop for EcdsaPrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for EcdsaPrivateKey {}

impl PartialEq for EcdsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        if self.curve != other.curve {
            return false;
        }
        let s = field::curve_for(self.curve).scalar.limbs;
        bool::from(field::limbs_eq(&self.d, &other.d, s))
    }
}

impl Eq for EcdsaPrivateKey {}

impl EcdsaPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.d.zeroize();
    }

    /// Generate a fresh private key on `curve_id` using `rng`.
    pub fn generate(curve_id: CurveId, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let c = field::curve_for(curve_id);
        let buf_len = c.scalar.byte_len;
        let excess_bits = buf_len * 8 - c.scalar.bit_len;
        let mut buf = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
        let slice = &mut buf[..buf_len];
        for _ in 0..128 {
            rng.try_fill_bytes(slice)?;
            if excess_bits > 0 {
                slice[0] &= 0xffu8 >> excess_bits;
            }
            let mut d = field::from_be_bytes(slice, buf_len);
            if bool::from(field::limbs_in_range_1_to(&d, &c.scalar.m, c.scalar.limbs)) {
                return Ok(Self { curve: curve_id, d });
            }
            d.zeroize();
        }
        Err(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidScalar,
        ))
    }

    /// Construct a private key from big-endian scalar bytes (`1 <= bytes.len() <= field_bytes`
    /// and `1 <= d < n`).
    pub fn from_bytes(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Self> {
        let max_len = curve_id.field_bytes();
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(CryptoError::InvalidKeySize {
                expected: match curve_id {
                    CurveId::P256 => "1..=32",
                    CurveId::P384 => "1..=48",
                    CurveId::P521 => "1..=66",
                },
                actual: bytes.len(),
            });
        }
        let c = field::curve_for(curve_id);
        let mut d = field::from_be_bytes(bytes, max_len);
        if !bool::from(field::limbs_in_range_1_to(&d, &c.scalar.m, c.scalar.limbs)) {
            d.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        Ok(Self { curve: curve_id, d })
    }

    #[cfg(feature = "alloc")]
    #[allow(dead_code)]
    pub(crate) fn from_bn(curve_id: CurveId, mut scalar: Bn) -> CryptoResult<Self> {
        let c = field::curve_for(curve_id);
        if scalar.limbs.len() > c.scalar.limbs {
            scalar.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let mut d = field::limbs_zero();
        for (dst, &src) in d.iter_mut().zip(scalar.limbs.iter()) {
            *dst = src;
        }
        scalar.zeroize();
        if !bool::from(field::limbs_in_range_1_to(&d, &c.scalar.m, c.scalar.limbs)) {
            d.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        Ok(Self { curve: curve_id, d })
    }

    /// Serialize the private scalar as big-endian bytes padded to
    /// `self.curve().field_bytes()` into `out`, returning the bytes written.
    pub fn to_bytes_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let width = self.curve.field_bytes();
        if out.len() < width {
            return Err(CryptoError::BufferTooSmall);
        }
        field::to_be_bytes_padded(&self.d, &mut out[..width]);
        Ok(width)
    }

    /// Serialize the private scalar as big-endian bytes padded to `self.curve().field_bytes()`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let width = self.curve.field_bytes();
        let mut out = Zeroizing::new(vec![0u8; width]);
        field::to_be_bytes_padded(&self.d, &mut out);
        out
    }

    /// Curve identifier bound to this private key.
    pub const fn curve(&self) -> CurveId {
        self.curve
    }

    /// Derive the corresponding [`EcdsaPublicKey`] (`d * G`).
    #[must_use]
    pub fn public_key(&self) -> EcdsaPublicKey {
        let c = field::curve_for(self.curve);
        let point = field::scalar_mul_base(c, &self.d);
        EcdsaPublicKey {
            curve: self.curve,
            point,
        }
    }

    /// Sign `msg` hashed with `digest_id` using a random nonce from `rng`.
    ///
    /// # Errors
    ///
    /// Returns an error if the private scalar is out of range or a signature
    /// cannot be produced.
    #[must_use = "result must be used"]
    pub fn sign(
        &self,
        digest_id: DigestId,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<EcdsaSignature> {
        let (buf, len) = digest_stack(digest_id, msg);
        self.sign_prehash(&buf[..len], rng)
    }

    /// Sign an already-computed `digest_bytes` (FIPS 186-4: leftmost `min(N, outlen)`
    /// bits reduced mod `n`) using a random nonce from `rng`.
    ///
    /// # Errors
    ///
    /// Returns an error if the private scalar is out of range or a signature
    /// cannot be produced.
    #[must_use = "result must be used"]
    pub fn sign_prehash(
        &self,
        digest_bytes: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<EcdsaSignature> {
        let c = field::curve_for(self.curve);
        if !bool::from(field::limbs_in_range_1_to(
            &self.d,
            &c.scalar.m,
            c.scalar.limbs,
        )) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let e_mod = field::ecdsa_bits2int_mod(digest_bytes, &c.scalar);

        for _ in 0..128 {
            let mut k = sample_k(&c.scalar, rng)?;
            let sig = sign_with_k(c, &self.d, &e_mod, &k);
            k.zeroize();
            if let Some((r, s)) = sig {
                return Ok(EcdsaSignature { r, s });
            }
        }
        Err(CryptoError::SigningFailed(
            "ecdsa: failed to produce signature",
        ))
    }

    /// Deterministically sign `msg` under `digest_id` per RFC 6979.
    ///
    /// # Errors
    ///
    /// Returns an error if the private scalar is out of range or a signature
    /// cannot be produced.
    #[must_use = "result must be used"]
    pub fn sign_deterministic(
        &self,
        digest_id: DigestId,
        msg: &[u8],
    ) -> CryptoResult<EcdsaSignature> {
        let (buf, len) = digest_stack(digest_id, msg);
        self.sign_prehash_deterministic(digest_id, &buf[..len])
    }

    /// Deterministically sign an already-computed `digest_bytes` per RFC 6979.
    ///
    /// `digest_id` selects the underlying HMAC hash function for RFC 6979 §3.2
    /// and should match the hash used to compute `digest_bytes`.
    ///
    /// # Errors
    ///
    /// Returns an error if the private scalar is out of range or a signature
    /// cannot be produced.
    #[must_use = "result must be used"]
    pub fn sign_prehash_deterministic(
        &self,
        digest_id: DigestId,
        digest_bytes: &[u8],
    ) -> CryptoResult<EcdsaSignature> {
        let (r, s) = match digest_id {
            DigestId::Sha1 => {
                sign_digest_rfc6979_with(self.curve, crate::hash::sha1::new, &self.d, digest_bytes)
            }
            DigestId::Sha224 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha256::new224,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sha256 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha256::new256,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sha384 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha512::new384,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sha512 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha512::new512,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sha3_224 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new224,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sha3_256 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new256,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sha3_384 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new384,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sha3_512 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new512,
                &self.d,
                digest_bytes,
            ),
            DigestId::Sm3 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sm3::new_sm3,
                &self.d,
                digest_bytes,
            ),
            DigestId::Ripemd160 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::ripemd160::new_ripemd160,
                &self.d,
                digest_bytes,
            ),
        }?;
        Ok(EcdsaSignature { r, s })
    }
}

/// Sample `k` uniformly in `[1, n-1]` on the stack.
fn sample_k(params: &ModParams, rng: &mut impl CryptoRng) -> CryptoResult<Limbs> {
    let buf_len = params.byte_len;
    let excess_bits = buf_len * 8 - params.bit_len;
    let mut buf = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
    let slice = &mut buf[..buf_len];
    for _ in 0..128 {
        rng.try_fill_bytes(slice)?;
        if excess_bits > 0 {
            slice[0] &= 0xffu8 >> excess_bits;
        }
        let mut k = field::from_be_bytes(slice, buf_len);
        if bool::from(field::limbs_in_range_1_to(&k, &params.m, params.limbs)) {
            return Ok(k);
        }
        k.zeroize();
    }
    Err(CryptoError::SigningFailed("ecdsa: failed to sample nonce"))
}

/// Compute `(r, s)` for a validated nonce `k` in `[1, n-1]` and validated
/// private scalar `d` in `[1, n-1]` using constant-time pure-stack scalar math.
/// Returns `None` when `r == 0` or `s == 0` so the caller can retry.
fn sign_with_k(c: &StaticCurve, d: &Limbs, e_mod: &Limbs, k: &Limbs) -> Option<(Limbs, Limbs)> {
    let ns = c.scalar.limbs;
    let mut r_point = field::scalar_mul_base(c, k);
    if r_point.is_infinity() {
        r_point.zeroize();
        return None;
    }
    let r = field::sc_reduce_limbs(&r_point.x, &c.scalar);
    r_point.zeroize();
    if bool::from(field::limbs_is_zero(&r, ns)) {
        return None;
    }
    // s = k^{-1} * (e + r * d) mod n
    let mut kinv = field::sc_inv_ct(k, c);
    let mut rd = field::sc_mul(&r, d, c);
    let mut num = field::sc_add(e_mod, &rd, c);
    let s = field::sc_mul(&kinv, &num, c);
    kinv.zeroize();
    rd.zeroize();
    num.zeroize();
    if bool::from(field::limbs_is_zero(&s, ns)) {
        return None;
    }
    Some((r, s))
}

fn hmac_pieces<const N: usize, H, F>(hash_fn: F, key: &[u8], pieces: &[&[u8]]) -> [u8; N]
where
    H: Hash<N> + MaybeMarshalable,
    F: Fn() -> H,
{
    let mut mac = HMAC::new(hash_fn, key);
    for piece in pieces {
        mac.update(piece);
    }
    mac.finalize()
}

/// RFC 6979 §3.2 deterministic ECDSA signing over an already-computed digest.
/// Pure stack, zero heap allocation.
fn sign_digest_rfc6979_with<const HLEN: usize, H, F>(
    curve_id: CurveId,
    hash_fn: F,
    d: &Limbs,
    digest_bytes: &[u8],
) -> CryptoResult<(Limbs, Limbs)>
where
    H: Hash<HLEN> + MaybeMarshalable,
    F: Fn() -> H + Copy,
{
    debug_assert!(HLEN <= 64);
    let c = field::curve_for(curve_id);
    let ns = c.scalar.limbs;
    if !bool::from(field::limbs_in_range_1_to(d, &c.scalar.m, ns)) {
        return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
    }

    let qlen = c.scalar.bit_len;
    let rlen = c.scalar.byte_len;
    let e_mod = field::ecdsa_bits2int_mod(digest_bytes, &c.scalar);

    // §3.2 (a): x_octets = int2octets(x), h1_octets = bits2octets(h1)
    let mut x_octets = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
    let mut h1_octets = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
    field::to_be_bytes_padded(d, &mut x_octets[..rlen]);
    field::to_be_bytes_padded(&e_mod, &mut h1_octets[..rlen]);

    // §3.2 (b)-(c)
    let mut v = Zeroizing::new([0x01u8; HLEN]);
    let mut k_key = Zeroizing::new([0x00u8; HLEN]);

    // §3.2 (d)-(e)
    *k_key = hmac_pieces(
        hash_fn,
        &*k_key,
        &[&*v, &[0x00], &x_octets[..rlen], &h1_octets[..rlen]],
    );
    *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);

    // §3.2 (f)-(g)
    *k_key = hmac_pieces(
        hash_fn,
        &*k_key,
        &[&*v, &[0x01], &x_octets[..rlen], &h1_octets[..rlen]],
    );
    *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);

    // §3.2 (h)
    let mut t = Zeroizing::new([0u8; MAX_FIELD_BYTES + 64]);
    for _ in 0..128 {
        let mut tlen = 0usize;
        while tlen < rlen {
            *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);
            t[tlen..tlen + HLEN].copy_from_slice(&*v);
            tlen += HLEN;
        }

        let mut k = field::bits2int(&t[..tlen], qlen);
        if bool::from(field::limbs_in_range_1_to(&k, &c.scalar.m, ns)) {
            if let Some(sig) = sign_with_k(c, d, &e_mod, &k) {
                k.zeroize();
                return Ok(sig);
            }
        }
        k.zeroize();

        *k_key = hmac_pieces(hash_fn, &*k_key, &[&*v, &[0x00]]);
        *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);
    }

    Err(CryptoError::SigningFailed(
        "ecdsa: failed to produce signature",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_stack(s: &str, out: &mut [u8]) -> usize {
        // Count hex digits first to left-pad odd-length hex strings (P-521 RFC 6979 vectors).
        let hex_count = s.bytes().filter(|b| b.is_ascii_hexdigit()).count();
        let mut nibble = if hex_count % 2 == 1 { Some(0u8) } else { None };
        let mut pos = 0;
        for b in s.bytes() {
            let val = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => continue,
            };
            if let Some(hi) = nibble.take() {
                out[pos] = (hi << 4) | val;
                pos += 1;
            } else {
                nibble = Some(val);
            }
        }
        assert!(nibble.is_none());
        pos
    }

    fn limbs_hex(s: &str) -> Limbs {
        let mut buf = [0u8; MAX_FIELD_BYTES];
        let n = decode_hex_stack(s, &mut buf);
        field::from_be_bytes(&buf[..n], MAX_FIELD_BYTES)
    }

    fn sk_hex(curve_id: CurveId, s: &str) -> EcdsaPrivateKey {
        let mut buf = [0u8; MAX_FIELD_BYTES];
        let n = decode_hex_stack(s, &mut buf);
        EcdsaPrivateKey::from_bytes(curve_id, &buf[..n]).unwrap()
    }

    /// Rng that yields a single pre-chosen nonce (RFC 6979 `k`).
    struct FixedK {
        k: [u8; MAX_FIELD_BYTES],
        len: usize,
        used: bool,
    }
    impl CryptoRng for FixedK {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            if !self.used {
                let src = &self.k[..self.len];
                let n = out.len().min(src.len());
                let off = src.len().saturating_sub(out.len());
                if src.len() >= out.len() {
                    out[..n].copy_from_slice(&src[off..off + n]);
                } else {
                    let start = out.len() - src.len();
                    out[..start].fill(0);
                    out[start..].copy_from_slice(src);
                }
                self.used = true;
            } else {
                out.fill(0);
            }
            Ok(())
        }
    }

    fn fixed_k(k: &Limbs, order_bytes: usize) -> FixedK {
        let mut buf = [0u8; MAX_FIELD_BYTES];
        field::to_be_bytes_padded(k, &mut buf[..order_bytes]);
        FixedK {
            k: buf,
            len: order_bytes,
            used: false,
        }
    }

    /// Deterministic counter-based RNG for random-nonce tests.
    struct CounterRng(u64);
    impl CryptoRng for CounterRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    struct ConstRng(u8);
    impl CryptoRng for ConstRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            out.fill(self.0);
            Ok(())
        }
    }

    struct FailingRng;
    impl CryptoRng for FailingRng {
        fn try_fill_bytes(&mut self, _out: &mut [u8]) -> CryptoResult<()> {
            Err(CryptoError::RngError)
        }
    }

    /// RFC 6979 A.2.5 — P-256 with SHA-256, message "sample".
    #[test]
    fn rfc6979_p256_sha256_sample() {
        let sk = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let k = limbs_hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
        let expect = EcdsaSignature::from_limbs(
            limbs_hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
            limbs_hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
        )
        .unwrap();

        let msg = b"sample";
        let mut rng = fixed_k(&k, 32);
        let sig = sk.sign(DigestId::Sha256, msg, &mut rng).unwrap();
        assert_eq!(sig, expect);

        let pk = sk.public_key();
        pk.verify(DigestId::Sha256, msg, &sig).unwrap();
        assert_eq!(
            pk.verify(DigestId::Sha256, b"taste", &sig).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    /// RFC 6979 A.2.5 — P-256 with SHA-256, message "test".
    #[test]
    fn rfc6979_p256_sha256_test() {
        let sk = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let k = limbs_hex("D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0");
        let expect = EcdsaSignature::from_limbs(
            limbs_hex("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367"),
            limbs_hex("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083"),
        )
        .unwrap();

        let msg = b"test";
        let mut rng = fixed_k(&k, 32);
        let sig = sk.sign(DigestId::Sha256, msg, &mut rng).unwrap();
        assert_eq!(sig, expect);

        sk.public_key().verify(DigestId::Sha256, msg, &sig).unwrap();
    }

    /// RFC 6979 A.2.6 — P-384 with SHA-384, message "sample".
    #[test]
    fn rfc6979_p384_sha384_sample() {
        let sk = sk_hex(
            CurveId::P384,
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let k = limbs_hex(
            "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA
             2907E3E83BA95368623B8C4686915CF9",
        );
        let expect = EcdsaSignature::from_limbs(
            limbs_hex(
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C
                 81A648152E44ACF96E36DD1E80FABE46",
            ),
            limbs_hex(
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F
                 A329C145786E679E7B82C71A38628AC8",
            ),
        )
        .unwrap();

        let msg = b"sample";
        let mut rng = fixed_k(&k, 48);
        let sig = sk.sign(DigestId::Sha384, msg, &mut rng).unwrap();
        assert_eq!(sig, expect);

        let pk = sk.public_key();
        pk.verify(DigestId::Sha384, msg, &sig).unwrap();
        assert_eq!(
            pk.verify(DigestId::Sha384, b"taste", &sig).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    /// RFC 6979 A.2.6 — P-384 with SHA-384, message "test".
    #[test]
    fn rfc6979_p384_sha384_test() {
        let sk = sk_hex(
            CurveId::P384,
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let k = limbs_hex(
            "015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092AD
             A71F4A459BC0DA98ADB95837DB8312EA",
        );
        let expect = EcdsaSignature::from_limbs(
            limbs_hex(
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB
                 0542A7F0812998DA8F1DD3CA3CF023DB",
            ),
            limbs_hex(
                "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0
                 6A739F040649A667BF3B828246BAA5A5",
            ),
        )
        .unwrap();

        let msg = b"test";
        let mut rng = fixed_k(&k, 48);
        let sig = sk.sign(DigestId::Sha384, msg, &mut rng).unwrap();
        assert_eq!(sig, expect);

        sk.public_key().verify(DigestId::Sha384, msg, &sig).unwrap();
    }

    /// RFC 6979 A.2.7 — P-521 with SHA-512, message "sample".
    #[test]
    fn rfc6979_p521_sha512_sample() {
        let sk = sk_hex(
            CurveId::P521,
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C
             AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83
             538",
        );
        let k = limbs_hex(
            "1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F1019
             8B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBF
             FD3",
        );
        let expect = EcdsaSignature::from_limbs(
            limbs_hex(
                "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1
                 74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E37
                 7FA",
            ),
            limbs_hex(
                "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2
                 82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A
                 67A",
            ),
        )
        .unwrap();

        let msg = b"sample";
        let mut rng = fixed_k(&k, 66);
        let sig = sk.sign(DigestId::Sha512, msg, &mut rng).unwrap();
        assert_eq!(sig, expect);

        let pk = sk.public_key();
        pk.verify(DigestId::Sha512, msg, &sig).unwrap();
        assert_eq!(
            pk.verify(DigestId::Sha512, b"taste", &sig).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    /// Random-nonce sign/verify and keygen roundtrip on every curve.
    #[test]
    fn sign_verify_roundtrip() {
        let mut rng = CounterRng(0xdead_beef_cafe_babe);
        let cases = [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ];
        for (cid, did) in cases {
            let width = cid.field_bytes();
            let sk = EcdsaPrivateKey::generate(cid, &mut rng).unwrap();
            assert_eq!(sk.curve(), cid);
            let mut sk_buf = [0u8; MAX_FIELD_BYTES];
            assert_eq!(sk.to_bytes_into(&mut sk_buf[..width]).unwrap(), width);
            let sk_rt = EcdsaPrivateKey::from_bytes(cid, &sk_buf[..width]).unwrap();
            assert_eq!(sk_rt, sk);

            let pk = sk.public_key();
            assert_eq!(pk.curve(), cid);
            let sec1_len = 1 + 2 * width;
            let mut sec1 = [0u8; 1 + 2 * MAX_FIELD_BYTES];
            assert_eq!(pk.to_sec1_into(&mut sec1[..sec1_len]).unwrap(), sec1_len);
            let pk_rt = EcdsaPublicKey::from_sec1_bytes(cid, &sec1[..sec1_len]).unwrap();
            assert_eq!(pk_rt, pk);

            let msg = b"hello asymmetric world";
            let sig = sk.sign(did, msg, &mut rng).unwrap();
            pk.verify(did, msg, &sig).unwrap();
            assert_eq!(
                pk.verify(did, b"other", &sig).unwrap_err(),
                CryptoError::AuthenticationFailed
            );
        }
    }

    /// `sign_prehash`/`verify_prehash` round-trip on P-256 and P-384 with
    /// known private scalars (the RFC 6979 A.2.5 / A.2.6 keys).
    #[test]
    fn sign_prehash_verify_prehash_roundtrip() {
        let sk_p256 = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let sk_p384 = sk_hex(
            CurveId::P384,
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let mut rng = CounterRng(0x0123_4567_89ab_cdef);
        for (sk, digest_len) in [(&sk_p256, 32usize), (&sk_p384, 48usize)] {
            let pk = sk.public_key();
            let mut h = [0u8; 48];
            for (i, slot) in h[..digest_len].iter_mut().enumerate() {
                *slot = (i as u8).wrapping_mul(7).wrapping_add(1);
            }
            let sig = sk.sign_prehash(&h[..digest_len], &mut rng).unwrap();
            pk.verify_prehash(&h[..digest_len], &sig).unwrap();
        }
    }

    /// Cross-check: the message-level `sign` and the digest-level
    /// `verify_prehash` must agree, and vice versa.
    #[test]
    fn sign_message_verify_prehash_cross_check() {
        let sk = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let pk = sk.public_key();
        let msg = b"cross-check message";

        let k = limbs_hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
        let mut rng = fixed_k(&k, 32);
        let sig = sk.sign(DigestId::Sha256, msg, &mut rng).unwrap();
        let (h_buf, h_len) = digest_stack(DigestId::Sha256, msg);
        let h = &h_buf[..h_len];
        pk.verify_prehash(h, &sig).unwrap();
        pk.verify(DigestId::Sha256, msg, &sig).unwrap();

        let mut rng = CounterRng(0xfeed_face_dead_beef);
        let sig2 = sk.sign_prehash(h, &mut rng).unwrap();
        pk.verify(DigestId::Sha256, msg, &sig2).unwrap();
        pk.verify_prehash(h, &sig2).unwrap();
    }

    /// `verify_prehash` must reject a corrupted or truncated digest.
    #[test]
    fn verify_prehash_rejects_corrupted_digest() {
        let sk = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let pk = sk.public_key();
        let (mut h_buf, h_len) = digest_stack(DigestId::Sha256, b"negative test message");
        let h = &mut h_buf[..h_len];
        let mut rng = CounterRng(7);
        let sig = sk.sign_prehash(h, &mut rng).unwrap();
        pk.verify_prehash(h, &sig).unwrap();

        h[0] ^= 0x01;
        assert_eq!(
            pk.verify_prehash(h, &sig).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        h[0] ^= 0x01;

        assert_eq!(
            pk.verify_prehash(&h[..31], &sig).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    struct StagedRng {
        invalid_draws: usize,
        invalid_byte: u8,
        valid_byte: u8,
        calls: usize,
    }
    impl CryptoRng for StagedRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            let b = if self.calls < self.invalid_draws {
                self.invalid_byte
            } else {
                self.valid_byte
            };
            self.calls += 1;
            out.fill(b);
            Ok(())
        }
    }

    #[test]
    fn broken_rng_returns_error_instead_of_nonce_one() {
        let mut d_bytes = [0u8; 32];
        decode_hex_stack(
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
            &mut d_bytes,
        );
        let msg = b"broken rng must never produce k=1 signature";
        let expected_err = Err(CryptoError::SigningFailed("ecdsa: failed to sample nonce"));

        for (cid, did) in [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ] {
            let sk = EcdsaPrivateKey::from_bytes(cid, &d_bytes).unwrap();
            let pk = sk.public_key();
            for bad_byte in [0x00u8, 0xffu8] {
                let mut broken = StagedRng {
                    invalid_draws: 128,
                    invalid_byte: bad_byte,
                    valid_byte: 0x01,
                    calls: 0,
                };
                assert_eq!(
                    sk.sign(did, msg, &mut broken),
                    expected_err,
                    "broken RNG ({bad_byte:#x}) must fail on {cid:?}"
                );
                assert_eq!(broken.calls, 128, "must attempt all 128 retries on {cid:?}");
            }

            let mut boundary_ok = StagedRng {
                invalid_draws: 127,
                invalid_byte: 0x00,
                valid_byte: 0x01,
                calls: 0,
            };
            let sig = sk.sign(did, msg, &mut boundary_ok).unwrap();
            assert_eq!(boundary_ok.calls, 128);
            pk.verify(did, msg, &sig).unwrap();
        }
    }

    /// RFC 6979 A.2.5 — built-in deterministic signing on P-256 with SHA-256.
    #[test]
    fn rfc6979_deterministic_p256_sha256_vectors() {
        let sk = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let pk = sk.public_key();

        let vectors = [
            (
                b"sample".as_slice(),
                "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            ),
            (
                b"test".as_slice(),
                "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
                "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
            ),
        ];

        for (msg, exp_r_hex, exp_s_hex) in vectors {
            let expect =
                EcdsaSignature::from_limbs(limbs_hex(exp_r_hex), limbs_hex(exp_s_hex)).unwrap();

            let sig = sk.sign_deterministic(DigestId::Sha256, msg).unwrap();
            assert_eq!(sig, expect, "P-256 deterministic");
            pk.verify(DigestId::Sha256, msg, &sig).unwrap();

            let (h_buf, h_len) = digest_stack(DigestId::Sha256, msg);
            let sig2 = sk
                .sign_prehash_deterministic(DigestId::Sha256, &h_buf[..h_len])
                .unwrap();
            assert_eq!(sig2, sig);
            pk.verify_prehash(&h_buf[..h_len], &expect).unwrap();
        }
    }

    /// RFC 6979 A.2.6 — built-in deterministic signing on P-384 with SHA-384.
    #[test]
    fn rfc6979_deterministic_p384_sha384_vectors() {
        let sk = sk_hex(
            CurveId::P384,
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let pk = sk.public_key();

        let vectors = [
            (
                b"sample".as_slice(),
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C
                 81A648152E44ACF96E36DD1E80FABE46",
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F
                 A329C145786E679E7B82C71A38628AC8",
            ),
            (
                b"test".as_slice(),
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB
                 0542A7F0812998DA8F1DD3CA3CF023DB",
                "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0
                 6A739F040649A667BF3B828246BAA5A5",
            ),
        ];

        for (msg, exp_r_hex, exp_s_hex) in vectors {
            let expect =
                EcdsaSignature::from_limbs(limbs_hex(exp_r_hex), limbs_hex(exp_s_hex)).unwrap();

            let sig = sk.sign_deterministic(DigestId::Sha384, msg).unwrap();
            assert_eq!(sig, expect, "P-384 deterministic");
            pk.verify(DigestId::Sha384, msg, &sig).unwrap();

            let (h_buf, h_len) = digest_stack(DigestId::Sha384, msg);
            let sig2 = sk
                .sign_prehash_deterministic(DigestId::Sha384, &h_buf[..h_len])
                .unwrap();
            assert_eq!(sig2, sig);
            pk.verify_prehash(&h_buf[..h_len], &expect).unwrap();
        }
    }

    /// RFC 6979 A.2.7 — built-in deterministic signing on P-521 with SHA-512.
    #[test]
    fn rfc6979_deterministic_p521_sha512_vector() {
        let sk = sk_hex(
            CurveId::P521,
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C
             AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83
             538",
        );
        let expect = EcdsaSignature::from_limbs(
            limbs_hex(
                "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1
                 74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E37
                 7FA",
            ),
            limbs_hex(
                "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2
                 82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A
                 67A",
            ),
        )
        .unwrap();

        let msg = b"sample";
        let sig = sk.sign_deterministic(DigestId::Sha512, msg).unwrap();
        assert_eq!(sig, expect, "P-521 deterministic");

        let (h_buf, h_len) = digest_stack(DigestId::Sha512, msg);
        let sig2 = sk
            .sign_prehash_deterministic(DigestId::Sha512, &h_buf[..h_len])
            .unwrap();
        assert_eq!(sig2, sig);

        let pk = sk.public_key();
        pk.verify(DigestId::Sha512, msg, &sig).unwrap();
        assert_eq!(
            pk.verify(DigestId::Sha512, b"taste", &sig).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn rfc6979_bits2int_p521_shift_exact() {
        let mut buf = [0u8; 128];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(37).wrapping_add(0x81);
        }
        let got = field::bits2int(&buf, 521);

        // Verify bit-by-bit against the leftmost 521 bits of `buf`.
        for b in 0..521 {
            // Bit `b` (LSB = 0) corresponds to bit `(520 - b)` from MSB of `buf`.
            let msb_pos = 520 - b;
            let expect_bit = ((buf[msb_pos / 8] >> (7 - (msb_pos % 8))) & 1) as u64;
            let actual_bit = (got[b / 64] >> (b % 64)) & 1;
            assert_eq!(actual_bit, expect_bit, "bit {b}");
        }
        assert_eq!(got[8] >> 9, 0);

        // Byte-aligned truncation (`excess == 0`).
        assert_eq!(
            field::bits2int(&buf[..64], 256),
            field::from_be_bytes(&buf[..32], 32)
        );
        assert_eq!(
            field::bits2int(&buf[..64], 384),
            field::from_be_bytes(&buf[..48], 48)
        );

        // Exact boundary and short inputs must not shift.
        assert_eq!(
            field::bits2int(&buf[..32], 256),
            field::from_be_bytes(&buf[..32], 32)
        );
        assert_eq!(
            field::bits2int(&buf[..64], 521),
            field::from_be_bytes(&buf[..64], 64)
        );
    }

    #[test]
    fn rfc6979_cross_hashes_determinism_and_all_digests() {
        let mut d_bytes = [0u8; 32];
        decode_hex_stack(
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
            &mut d_bytes,
        );
        let msg = b"deterministic cross-hash vector";
        let combos = [
            (CurveId::P256, DigestId::Sha512),
            (CurveId::P256, DigestId::Sha3_256),
            (CurveId::P256, DigestId::Sm3),
            (CurveId::P384, DigestId::Sha256),
            (CurveId::P521, DigestId::Sha256),
            (CurveId::P521, DigestId::Sha384),
        ];
        for (cid, did) in combos {
            let sk = EcdsaPrivateKey::from_bytes(cid, &d_bytes).unwrap();
            let pk = sk.public_key();
            let sig1 = sk.sign_deterministic(did, msg).unwrap();
            let sig2 = sk.sign_deterministic(did, msg).unwrap();
            assert_eq!(sig1, sig2, "{cid:?}/{did:?}");
            pk.verify(did, msg, &sig1).unwrap();
            assert_eq!(
                pk.verify(did, b"other", &sig1).unwrap_err(),
                CryptoError::AuthenticationFailed
            );

            let sig3 = sk.sign_deterministic(did, b"other").unwrap();
            assert_ne!(sig1, sig3);
        }

        let sk_p256 = EcdsaPrivateKey::from_bytes(CurveId::P256, &d_bytes).unwrap();
        let pk_p256 = sk_p256.public_key();
        let (fixed_buf, fixed_len) = digest_stack(DigestId::Sha256, msg);
        let fixed_digest = &fixed_buf[..fixed_len];
        let all_digests = [
            DigestId::Sha1,
            DigestId::Sha224,
            DigestId::Sha256,
            DigestId::Sha384,
            DigestId::Sha512,
            DigestId::Sha3_224,
            DigestId::Sha3_256,
            DigestId::Sha3_384,
            DigestId::Sha3_512,
            DigestId::Sm3,
            DigestId::Ripemd160,
        ];
        let mut sigs = [const { None }; 11];
        for (i, &did) in all_digests.iter().enumerate() {
            sigs[i] = Some(
                sk_p256
                    .sign_prehash_deterministic(did, fixed_digest)
                    .unwrap(),
            );
        }
        for i in 0..sigs.len() {
            let si = sigs[i].as_ref().unwrap();
            pk_p256.verify_prehash(fixed_digest, si).unwrap();
            for j in (i + 1)..sigs.len() {
                assert_ne!(
                    si,
                    sigs[j].as_ref().unwrap(),
                    "{:?} and {:?} must not collide",
                    all_digests[i],
                    all_digests[j]
                );
            }
        }
    }

    #[test]
    fn rfc6979_bits2octets_reduces_digest_mod_n_and_handles_empty_digest() {
        let sk = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let pk = sk.public_key();

        let digest_ge_n = [0xffu8; 32];
        let reduced = field::sc_reduce_be_bytes(&digest_ge_n, &field::P256.scalar);
        let mut digest_reduced = [0u8; 32];
        field::to_be_bytes_padded(&reduced, &mut digest_reduced);
        assert_ne!(digest_ge_n, digest_reduced);

        let sig_hi = sk
            .sign_prehash_deterministic(DigestId::Sha256, &digest_ge_n)
            .unwrap();
        let sig_red = sk
            .sign_prehash_deterministic(DigestId::Sha256, &digest_reduced)
            .unwrap();
        assert_eq!(sig_hi, sig_red, "bits2octets must reduce h1 >= n mod n");
        pk.verify_prehash(&digest_ge_n, &sig_hi).unwrap();

        let digest_overlong = [0xffu8; 64];
        let sig_over = sk
            .sign_prehash_deterministic(DigestId::Sha512, &digest_overlong)
            .unwrap();
        let sig_over_red = sk
            .sign_prehash_deterministic(DigestId::Sha512, &digest_reduced)
            .unwrap();
        assert_eq!(sig_over, sig_over_red);
        pk.verify_prehash(&digest_overlong, &sig_over).unwrap();

        let sig_empty = sk
            .sign_prehash_deterministic(DigestId::Sha256, &[])
            .unwrap();
        let sig_zero = sk
            .sign_prehash_deterministic(DigestId::Sha256, &[0u8; 32])
            .unwrap();
        assert_eq!(sig_empty, sig_zero);
        pk.verify_prehash(&[], &sig_empty).unwrap();
    }

    /// DER, fixed-width (P1363), and raw component signature encoding roundtrip
    /// across all three curves (including P-521's multi-byte DER length).
    #[test]
    fn signature_der_and_fixed_roundtrip() {
        let mut rng = CounterRng(0x4242_1337_cafe_f00d);
        for (cid, did) in [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ] {
            let sk = EcdsaPrivateKey::generate(cid, &mut rng).unwrap();
            let pk = sk.public_key();
            let msg = b"der and fixed encoding roundtrip";
            let sig = sk.sign_deterministic(did, msg).unwrap();

            // Stack DER roundtrip.
            let mut der_buf = [0u8; MAX_DER_SIG_LEN];
            let der_len = sig.to_der_into(&mut der_buf).unwrap();
            assert_eq!(der_buf[0], 0x30);
            assert_eq!(
                sig.to_der_into(&mut der_buf[..der_len - 1]).unwrap_err(),
                CryptoError::BufferTooSmall
            );
            let from_der = EcdsaSignature::from_der(&der_buf[..der_len]).unwrap();
            assert_eq!(from_der, sig);
            pk.verify(did, msg, &from_der).unwrap();

            // Stack fixed-width roundtrip.
            let width = cid.field_bytes();
            let mut fixed_buf = [0u8; 2 * MAX_FIELD_BYTES];
            assert_eq!(
                sig.to_fixed_bytes_into(cid, &mut fixed_buf[..2 * width - 1])
                    .unwrap_err(),
                CryptoError::BufferTooSmall
            );
            let fixed_len = sig
                .to_fixed_bytes_into(cid, &mut fixed_buf[..2 * width])
                .unwrap();
            assert_eq!(fixed_len, 2 * width);
            let from_fixed =
                EcdsaSignature::from_fixed_bytes(cid, &fixed_buf[..fixed_len]).unwrap();
            assert_eq!(from_fixed, sig);
            pk.verify(did, msg, &from_fixed).unwrap();

            #[cfg(feature = "alloc")]
            {
                let from_comp =
                    EcdsaSignature::from_components(&sig.r_bytes(), &sig.s_bytes()).unwrap();
                assert_eq!(from_comp, sig);
                assert_eq!(sig.to_der().as_slice(), &der_buf[..der_len]);
                assert_eq!(
                    sig.to_fixed_bytes(cid).unwrap().as_slice(),
                    &fixed_buf[..fixed_len]
                );
            }
        }

        // Small components pad cleanly to fixed width and roundtrip through DER.
        let small = EcdsaSignature::from_components(&[0x01], &[0x80]).unwrap();
        let mut small_der = [0u8; MAX_DER_SIG_LEN];
        let small_der_len = small.to_der_into(&mut small_der).unwrap();
        assert_eq!(
            &small_der[..small_der_len],
            &[0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]
        );
        assert_eq!(
            EcdsaSignature::from_der(&small_der[..small_der_len]).unwrap(),
            small
        );
        let mut small_fixed = [0u8; 64];
        assert_eq!(
            small
                .to_fixed_bytes_into(CurveId::P256, &mut small_fixed)
                .unwrap(),
            64
        );
        assert_eq!(small_fixed[31], 0x01);
        assert_eq!(small_fixed[63], 0x80);
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &small_fixed).unwrap(),
            small
        );

        #[cfg(feature = "alloc")]
        {
            assert_eq!(small.r_bytes(), vec![0x01]);
            assert_eq!(small.s_bytes(), vec![0x80]);
        }

        // Component exceeding target curve width must fail `to_fixed_bytes_into`.
        let wide = EcdsaSignature::from_components(&[0x01; 33], &[0x01]).unwrap();
        let mut out = [0u8; 96];
        assert_eq!(
            wide.to_fixed_bytes_into(CurveId::P256, &mut out[..64])
                .unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert!(wide.to_fixed_bytes_into(CurveId::P384, &mut out).is_ok());
    }

    /// Invalid signatures, malformed DER/fixed encodings, and invalid keys are rejected.
    #[test]
    fn reject_invalid_keys_and_signatures() {
        assert_eq!(
            EcdsaSignature::from_components(&[], &[1]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::InvalidEncoding)
        );
        assert_eq!(
            EcdsaSignature::from_components(&[1], &[]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::InvalidEncoding)
        );
        assert_eq!(
            EcdsaSignature::from_components(&[0, 0], &[1]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            EcdsaSignature::from_components(&[1], &[0]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            EcdsaSignature::from_limbs(field::limbs_zero(), field::limbs_one()).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            EcdsaSignature::from_limbs(field::limbs_one(), field::limbs_zero()).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );

        // Malformed / non-canonical / zero-component DER signatures.
        assert_eq!(
            EcdsaSignature::from_der(&[]).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::UnexpectedTag)
        );
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01])
                .unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00])
                .unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01])
                .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidInteger)
        );
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01])
                .unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::NonCanonical)
        );
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00])
                .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::TrailingData)
        );

        // Invalid fixed-width signatures: wrong length or zero r/s.
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &[]).unwrap_err(),
            CryptoError::InvalidLength
        );
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &[1u8; 63]).unwrap_err(),
            CryptoError::InvalidLength
        );
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &[1u8; 65]).unwrap_err(),
            CryptoError::InvalidLength
        );
        let mut zero_r = [0u8; 64];
        zero_r[63] = 1;
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &zero_r).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        let mut zero_s = [0u8; 64];
        zero_s[31] = 1;
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &zero_s).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );

        for cid in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let c = field::curve_for(cid);
            let width = cid.field_bytes();
            let s = c.field.limbs;
            let p = &c.field.m;
            let expected_key_size = match cid {
                CurveId::P256 => "1..=32",
                CurveId::P384 => "1..=48",
                CurveId::P521 => "1..=66",
            };

            assert_eq!(
                EcdsaPrivateKey::from_bytes(cid, &[]).unwrap_err(),
                CryptoError::InvalidKeySize {
                    expected: expected_key_size,
                    actual: 0,
                }
            );
            let mut overlong = [0u8; MAX_FIELD_BYTES + 1];
            overlong[width] = 1;
            assert_eq!(
                EcdsaPrivateKey::from_bytes(cid, &overlong[..width + 1]).unwrap_err(),
                CryptoError::InvalidKeySize {
                    expected: expected_key_size,
                    actual: width + 1,
                }
            );
            let zeros = [0u8; MAX_FIELD_BYTES];
            assert_eq!(
                EcdsaPrivateKey::from_bytes(cid, &zeros[..width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
            let mut n_bytes = [0u8; MAX_FIELD_BYTES];
            field::to_be_bytes_padded(&c.scalar.m, &mut n_bytes[..width]);
            assert_eq!(
                EcdsaPrivateKey::from_bytes(cid, &n_bytes[..width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );

            #[cfg(feature = "alloc")]
            {
                let bn_c = crate::internal::ec::curve(cid);
                assert_eq!(
                    EcdsaPrivateKey::from_bn(cid, Bn::zero()).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
                assert_eq!(
                    EcdsaPrivateKey::from_bn(cid, bn_c.n.clone()).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
                assert_eq!(
                    EcdsaPrivateKey::from_bn(cid, bn_c.n.add(&Bn::one())).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
                assert_eq!(
                    EcdsaPrivateKey::from_bn(cid, bn_c.n.add(&bn_c.n)).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
            }

            assert_eq!(
                EcdsaPrivateKey::generate(cid, &mut ConstRng(0x00)).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar)
            );
            assert_eq!(
                EcdsaPrivateKey::generate(cid, &mut ConstRng(0xff)).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar)
            );

            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &[]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
            );
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &[0x00]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
            );
            for bad_prefix in [0x01u8, 0x05u8, 0x06u8] {
                let mut bad = [0u8; 1 + MAX_FIELD_BYTES];
                bad[0] = bad_prefix;
                field::to_be_bytes_padded(&c.gx, &mut bad[1..1 + width]);
                assert_eq!(
                    EcdsaPublicKey::from_sec1_bytes(cid, &bad[..1 + width]).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
                );
            }

            let off_curve = AffinePoint {
                x: c.gx,
                y: field::mod_add(&c.gy, &field::limbs_one(), p, s),
                infinity: false,
            };
            let mut sec1_off = [0u8; 1 + 2 * MAX_FIELD_BYTES];
            sec1_off[0] = 0x04;
            field::to_be_bytes_padded(&off_curve.x, &mut sec1_off[1..1 + width]);
            field::to_be_bytes_padded(&off_curve.y, &mut sec1_off[1 + width..1 + 2 * width]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &sec1_off[..1 + 2 * width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::PointNotOnCurve)
            );

            // True non-canonical SEC1 encoding: lift a small-x point to (x + p, y).
            let (x_small, y_valid) = (1u64..128)
                .find_map(|xv| {
                    let mut x = field::limbs_zero();
                    x[0] = xv;
                    let x_d = field::fe_to_domain(&x, c);
                    let x2_d = field::fe_sqr(&x_d, c);
                    let x3_d = field::fe_mul(&x2_d, &x_d, c);
                    let ax_d = field::fe_mul(&c.a_domain, &x_d, c);
                    let rhs_d =
                        field::mod_add(&field::mod_add(&x3_d, &ax_d, p, s), &c.b_domain, p, s);
                    let y_d = field::fe_sqrt_ct(&rhs_d, c);
                    if bool::from(field::limbs_eq(&field::fe_sqr(&y_d, c), &rhs_d, s)) {
                        Some((x, field::fe_from_domain(&y_d, c)))
                    } else {
                        None
                    }
                })
                .expect("NIST curve has a small-x point");

            let mut sec1_canon = [0u8; 1 + 2 * MAX_FIELD_BYTES];
            sec1_canon[0] = 0x04;
            field::to_be_bytes_padded(&x_small, &mut sec1_canon[1..1 + width]);
            field::to_be_bytes_padded(&y_valid, &mut sec1_canon[1 + width..1 + 2 * width]);
            assert!(EcdsaPublicKey::from_sec1_bytes(cid, &sec1_canon[..1 + 2 * width]).is_ok());

            let mut x_plus_p = field::limbs_zero();
            let mut carry = 0u64;
            for j in 0..s {
                let (v1, c1) = x_small[j].overflowing_add(p[j]);
                let (v2, c2) = v1.overflowing_add(carry);
                x_plus_p[j] = v2;
                carry = (c1 as u64) | (c2 as u64);
            }
            assert_eq!(carry, 0);
            let mut sec1_non_canon = [0u8; 1 + 2 * MAX_FIELD_BYTES];
            sec1_non_canon[0] = 0x04;
            field::to_be_bytes_padded(&x_plus_p, &mut sec1_non_canon[1..1 + width]);
            field::to_be_bytes_padded(&y_valid, &mut sec1_non_canon[1 + width..1 + 2 * width]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &sec1_non_canon[..1 + 2 * width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );

            assert_eq!(
                EcdsaPublicKey::from_affine(cid, AffinePoint::infinity()).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::IdentityPoint)
            );
            assert_eq!(
                EcdsaPublicKey::from_affine(
                    cid,
                    AffinePoint {
                        x: c.field.m,
                        y: c.gy,
                        infinity: false,
                    }
                )
                .unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
            assert_eq!(
                EcdsaPublicKey::from_affine(cid, off_curve).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::PointNotOnCurve)
            );

            // Verification must reject r >= n and s >= n with AuthenticationFailed.
            let pk = EcdsaPrivateKey::from_bytes(cid, &[1]).unwrap().public_key();
            let sig_r_ge_n = EcdsaSignature::from_limbs(c.scalar.m, field::limbs_one()).unwrap();
            let sig_s_ge_n = EcdsaSignature::from_limbs(field::limbs_one(), c.scalar.m).unwrap();
            assert_eq!(
                pk.verify(DigestId::Sha256, b"msg", &sig_r_ge_n)
                    .unwrap_err(),
                CryptoError::AuthenticationFailed
            );
            assert_eq!(
                pk.verify(DigestId::Sha256, b"msg", &sig_s_ge_n)
                    .unwrap_err(),
                CryptoError::AuthenticationFailed
            );
        }
    }

    /// Debug formatting redacts private scalars, equality is constant-time,
    /// and zeroization clears internal secret limbs.
    #[test]
    fn zeroize_and_debug_redaction() {
        assert!(core::mem::needs_drop::<EcdsaPrivateKey>());
        let mut sk1 = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let sk2 = EcdsaPrivateKey::from_bytes(CurveId::P256, &[1]).unwrap();
        let sk_p384 = EcdsaPrivateKey::from_bytes(CurveId::P384, &[1]).unwrap();

        assert_eq!(sk1, sk1.clone());
        assert_ne!(sk1, sk2);
        assert_ne!(sk1, sk_p384);

        let pk1 = sk1.public_key();
        #[cfg(feature = "alloc")]
        {
            assert_eq!(
                alloc::format!("{sk1:?}"),
                "EcdsaPrivateKey { curve: P256, .. }"
            );
            assert_eq!(
                alloc::format!("{pk1:?}"),
                "EcdsaPublicKey { curve: P256, .. }"
            );
        }
        let _ = pk1;

        sk1.zeroize_secrets();
        assert_eq!(sk1.d, field::limbs_zero());
    }

    /// Compressed SEC1 decoding across P-256, P-384, and P-521.
    #[test]
    fn compressed_sec1_decoding_roundtrip_and_rejection() {
        let msg = b"compressed sec1 verification test";

        for (cid, did) in [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ] {
            let c = field::curve_for(cid);
            let width = cid.field_bytes();
            let s = c.field.limbs;
            let p = &c.field.m;

            let mut saw_even = false;
            let mut saw_odd = false;
            for d_val in 1u64..=16 {
                let sk = EcdsaPrivateKey::from_bytes(cid, &d_val.to_be_bytes()).unwrap();
                let pk = sk.public_key();
                let uncomp_len = 1 + 2 * width;
                let mut uncomp = [0u8; 1 + 2 * MAX_FIELD_BYTES];
                pk.to_sec1_into(&mut uncomp[..uncomp_len]).unwrap();
                let y_is_odd = (uncomp[uncomp_len - 1] & 1) == 1;
                if y_is_odd {
                    if saw_odd {
                        continue;
                    }
                    saw_odd = true;
                } else {
                    if saw_even {
                        continue;
                    }
                    saw_even = true;
                }

                let good_tag = if y_is_odd { 0x03u8 } else { 0x02u8 };
                let bad_tag = if y_is_odd { 0x02u8 } else { 0x03u8 };

                let mut comp = [0u8; 1 + MAX_FIELD_BYTES];
                comp[0] = good_tag;
                comp[1..1 + width].copy_from_slice(&uncomp[1..1 + width]);

                let pk_from_comp =
                    EcdsaPublicKey::from_sec1_bytes(cid, &comp[..1 + width]).unwrap();
                assert_eq!(pk_from_comp, pk, "{cid:?}: compressed decode mismatch");
                let mut rt_uncomp = [0u8; 1 + 2 * MAX_FIELD_BYTES];
                pk_from_comp
                    .to_sec1_into(&mut rt_uncomp[..uncomp_len])
                    .unwrap();
                assert_eq!(&rt_uncomp[..uncomp_len], &uncomp[..uncomp_len]);

                let sig = sk.sign_deterministic(did, msg).unwrap();
                assert_eq!(pk_from_comp.verify(did, msg, &sig), Ok(()));

                let mut flipped = comp;
                flipped[0] = bad_tag;
                let neg_pk = EcdsaPublicKey::from_sec1_bytes(cid, &flipped[..1 + width]).unwrap();
                assert_ne!(neg_pk, pk);
                assert_eq!(neg_pk.point.x, pk.point.x);
                assert_eq!(neg_pk.point.y, field::mod_neg(&pk.point.y, p, s));
                assert_eq!(
                    neg_pk.verify(did, msg, &sig),
                    Err(CryptoError::AuthenticationFailed)
                );

                if saw_even && saw_odd {
                    break;
                }
            }
            assert!(
                saw_even && saw_odd,
                "{cid:?}: expected both even and odd y points"
            );

            // Non-canonical x == p and x == p + 1.
            let mut x_eq_p = [0u8; 1 + MAX_FIELD_BYTES];
            x_eq_p[0] = 0x02;
            field::to_be_bytes_padded(p, &mut x_eq_p[1..1 + width]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &x_eq_p[..1 + width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
            let mut x_gt_p = *p;
            let mut carry = 1u64;
            for j in 0..s {
                let (v, o) = x_gt_p[j].overflowing_add(carry);
                x_gt_p[j] = v;
                carry = o as u64;
            }
            assert_eq!(carry, 0);
            let mut x_over_p = [0u8; 1 + MAX_FIELD_BYTES];
            x_over_p[0] = 0x03;
            field::to_be_bytes_padded(&x_gt_p, &mut x_over_p[1..1 + width]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &x_over_p[..1 + width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );

            // Quadratic non-residue x.
            let non_residue_x = (1u64..128)
                .find_map(|xv| {
                    let mut x = field::limbs_zero();
                    x[0] = xv;
                    let x_d = field::fe_to_domain(&x, c);
                    let x2_d = field::fe_sqr(&x_d, c);
                    let x3_d = field::fe_mul(&x2_d, &x_d, c);
                    let ax_d = field::fe_mul(&c.a_domain, &x_d, c);
                    let rhs_d =
                        field::mod_add(&field::mod_add(&x3_d, &ax_d, p, s), &c.b_domain, p, s);
                    let y_d = field::fe_sqrt_ct(&rhs_d, c);
                    (!bool::from(field::limbs_eq(&field::fe_sqr(&y_d, c), &rhs_d, s))).then_some(x)
                })
                .expect("NIST curve has a small-x quadratic non-residue");

            for tag in [0x02u8, 0x03u8] {
                let mut non_res = [0u8; 1 + MAX_FIELD_BYTES];
                non_res[0] = tag;
                field::to_be_bytes_padded(&non_residue_x, &mut non_res[1..1 + width]);
                assert_eq!(
                    EcdsaPublicKey::from_sec1_bytes(cid, &non_res[..1 + width]).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::PointNotOnCurve)
                );
            }

            // Wrong lengths for compressed points.
            for tag in [0x02u8, 0x03u8] {
                for bad_len in [1usize, width, 2 + width, 1 + 2 * width] {
                    let mut bad = [0u8; 1 + 2 * MAX_FIELD_BYTES];
                    bad[0] = tag;
                    assert_eq!(
                        EcdsaPublicKey::from_sec1_bytes(cid, &bad[..bad_len]).unwrap_err(),
                        CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
                    );
                }
            }
        }
    }

    #[test]
    fn failing_crypto_rng_propagates_without_panicking() {
        let mut rng = FailingRng;
        for (cid, did) in [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ] {
            assert_eq!(
                EcdsaPrivateKey::generate(cid, &mut rng).unwrap_err(),
                CryptoError::RngError
            );
            let sk = EcdsaPrivateKey::from_bytes(cid, &[1]).unwrap();
            assert_eq!(
                sk.sign(did, b"msg", &mut rng).unwrap_err(),
                CryptoError::RngError
            );
            assert_eq!(
                sk.sign_prehash(&[0x42u8; 32], &mut rng).unwrap_err(),
                CryptoError::RngError
            );
        }
    }
}
