//! SM2 elliptic-curve cryptography over SM2-P-256.
//!
//! * digital signature (GM/T 0003.2, [`Sm2PrivateKey::sign`]/[`Sm2PublicKey::verify`]):
//!   ZA = SM3(ENTL || ID || a || b || xG || yG || xA || yA),
//!   e = SM3(ZA || M), r = (e + x1) mod n,
//!   s = ((1 + d)^-1 * (k - r d)) mod n;
//! * public-key encryption (GB/T 32918.4-2016, [`Sm2PublicKey::encrypt`]/[`Sm2PrivateKey::decrypt`], [`crypt`]);
//! * key exchange with optional confirmation (GB/T 32918.3-2016, [`kap`]).
//!
//! All signing, verification, key generation, and key-exchange primitives run
//! on the stack with zero heap allocations (`no_std` without `alloc`).

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod crypt;
pub mod kap;

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::Hash;
use crate::internal::ec::field::{
    self, AffinePoint, Limbs, ModParams, StaticCurve, MAX_DER_SIG_LEN, MAX_FIELD_BYTES, MAX_LIMBS,
};
use crate::rng::CryptoRng;

#[cfg(feature = "alloc")]
use crate::internal::bn::Bn;
#[cfg(feature = "alloc")]
use crate::internal::ec::Curve;
#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Default user identity used for ZA in the GM/T sample vectors.
pub const DEFAULT_ID: &[u8] = b"1234567812345678";

#[cfg(feature = "alloc")]
fn hex_to_bytes(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[cfg(feature = "alloc")]
fn bn_hex(s: &str) -> Bn {
    Bn::from_be_bytes(&hex_to_bytes(s))
}

/// Legacy `Bn`-backed SM2-P-256 curve parameters (GM/T 0003.1).
/// Kept for internal cross-checking and `x509` tests.
#[cfg(feature = "alloc")]
#[allow(dead_code)]
pub(crate) fn sm2_curve() -> Curve {
    Curve::from_parts(
        bn_hex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF"),
        bn_hex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC"),
        bn_hex("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93"),
        bn_hex("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7"),
        bn_hex("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0"),
        bn_hex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123"),
    )
}

/// Streaming pure-stack `ZA = SM3(ENTL || ID || a || b || xG || yG || xA || yA)`.
pub(crate) fn compute_za_on(
    c: &StaticCurve,
    id: &[u8],
    pub_key: &AffinePoint,
) -> CryptoResult<[u8; 32]> {
    // ENTL is a 16-bit bit-length. `id.len() > 8191` would overflow `u16`
    // (`8192 * 8 == 65536`) and silently truncate the identity binding.
    if id.len() > 8191 {
        return Err(CryptoError::InvalidLength);
    }
    debug_assert!(pub_key.infinity || field::is_on_curve(c, pub_key));
    let mut h = crate::hash::sm3::new_sm3();
    let entl = (id.len() * 8) as u16;
    h.update(&entl.to_be_bytes());
    h.update(id);
    let mut coord = [0u8; 32];
    for val in [&c.a, &c.b, &c.gx, &c.gy, &pub_key.x, &pub_key.y] {
        field::to_be_bytes_padded(val, &mut coord);
        h.update(&coord);
    }
    Ok(h.finalize())
}

/// Streaming pure-stack `e = SM3(ZA || M)` as a 4-limb integer.
fn digest_e(za: &[u8; 32], msg: &[u8]) -> Limbs {
    let mut h = crate::hash::sm3::new_sm3();
    h.update(za);
    h.update(msg);
    let digest = h.finalize();
    field::from_be_bytes(&digest, 32)
}

/// Sample `k` in `[1, n-1]` on the stack.
pub(crate) fn sample_k(params: &ModParams, rng: &mut impl CryptoRng) -> CryptoResult<Limbs> {
    let mut buf = Zeroizing::new([0u8; 32]);
    for _ in 0..128 {
        rng.try_fill_bytes(&mut *buf)?;
        let mut k = field::from_be_bytes(&*buf, 32);
        if bool::from(field::limbs_in_range_1_to(&k, &params.m, params.limbs)) {
            return Ok(k);
        }
        k.zeroize();
    }
    Err(CryptoError::SigningFailed("sm2: failed to sample nonce"))
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// Upper exclusive bound `n - 1` for valid SM2 private keys (`1 <= d <= n - 2`).
#[inline]
fn sm2_n_minus_1() -> Limbs {
    field::sc_sub(&field::limbs_zero(), &field::limbs_one(), &field::SM2)
}

/// SM2 digital signature `(r, s)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sm2Signature {
    r: Limbs,
    s: Limbs,
}

impl core::hash::Hash for Sm2Signature {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.r.hash(state);
        self.s.hash(state);
    }
}

impl Sm2Signature {
    /// Construct a signature from big-endian `(r, s)` component bytes.
    /// Rejects empty slices, zero values, or oversized components.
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
        // SM2-P-256 scalars are 32 bytes. `MAX_FIELD_BYTES` (66) is the
        // cross-curve ceiling and would accept a component that cannot be a
        // valid SM2 signature integer.
        if r_trim.len() > 32 || s_trim.len() > 32 {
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

    /// Minimal big-endian bytes of `r`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn r_bytes(&self) -> Vec<u8> {
        let mut buf = [0u8; MAX_LIMBS * 8];
        field::to_minimal_be_slice(&self.r, &mut buf).to_vec()
    }

    /// Minimal big-endian bytes of `s`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn s_bytes(&self) -> Vec<u8> {
        let mut buf = [0u8; MAX_LIMBS * 8];
        field::to_minimal_be_slice(&self.s, &mut buf).to_vec()
    }

    /// Encode as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` into `out`,
    /// returning the number of bytes written.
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

    /// Decode from ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub fn from_der(der: &[u8]) -> CryptoResult<Self> {
        let (r, s) = field::decode_der_sig_stack(der, MAX_FIELD_BYTES)?;
        Self::from_limbs(r, s)
    }

    /// Encode as fixed-width 64-byte big-endian `r || s`.
    pub fn to_fixed_bytes(&self) -> CryptoResult<[u8; 64]> {
        if field::limbs_byte_len(&self.r) > 32 || field::limbs_byte_len(&self.s) > 32 {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::OutOfRange,
            ));
        }
        let mut out = [0u8; 64];
        field::to_be_bytes_padded(&self.r, &mut out[..32]);
        field::to_be_bytes_padded(&self.s, &mut out[32..]);
        Ok(out)
    }

    /// Decode from fixed-width 64-byte big-endian `r || s`.
    pub fn from_fixed_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != 64 {
            return Err(CryptoError::InvalidLength);
        }
        let r = field::from_be_bytes(&bytes[..32], 32);
        let s = field::from_be_bytes(&bytes[32..], 32);
        Self::from_limbs(r, s)
    }
}

/// SM2-P-256 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct Sm2PublicKey {
    point: AffinePoint,
}

impl core::hash::Hash for Sm2PublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.point.x.hash(state);
        self.point.y.hash(state);
        self.point.infinity.hash(state);
    }
}

impl core::fmt::Debug for Sm2PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sm2PublicKey")
            .field("curve", &"SM2-P-256")
            .finish()
    }
}

impl Sm2PublicKey {
    /// Decode a canonical SEC1 public key on SM2-P-256.
    ///
    /// Accepts uncompressed (`0x04 || x || y`, 65 bytes) and compressed
    /// (`0x02`/`0x03 || x`, 33 bytes) encodings. Infinity, non-canonical
    /// coordinates, and off-curve points are rejected.
    pub fn from_sec1_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        let point = field::decode_strict_sec1(&field::SM2, bytes)?;
        Ok(Self { point })
    }

    /// Encode as an uncompressed SEC1 point (`0x04 || x || y`, 65 bytes) into `out`,
    /// returning the bytes written (`65`).
    pub fn to_sec1_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        field::encode_uncompressed(&field::SM2, &self.point, out)
    }

    /// Encode as an uncompressed SEC1 point (`0x04 || x || y`, 65 bytes).
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn to_sec1_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; 65];
        let written = self
            .to_sec1_into(&mut out)
            .expect("validated SM2 public key fits 65 bytes");
        debug_assert_eq!(written, 65);
        out
    }

    #[cfg(test)]
    pub(crate) fn from_affine(point: AffinePoint) -> CryptoResult<Self> {
        let c = &field::SM2;
        if point.is_infinity() || !field::is_on_curve(c, &point) {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidPoint,
            ));
        }
        Ok(Self { point })
    }

    pub(crate) fn affine_point(&self) -> &AffinePoint {
        &self.point
    }

    /// `ZA = SM3(ENTL || ID || a || b || xG || yG || xA || yA)` over SM2-P-256.
    pub fn compute_za(&self, id: &[u8]) -> CryptoResult<[u8; 32]> {
        compute_za_on(&field::SM2, id, &self.point)
    }

    /// Verify an SM2 signature over `msg` and user identity `id`.
    pub fn verify(&self, msg: &[u8], id: &[u8], sig: &Sm2Signature) -> CryptoResult<()> {
        let c = &field::SM2;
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
        let za = compute_za_on(c, id, &self.point)?;
        let e = field::sc_reduce_limbs(&digest_e(&za, msg), &c.scalar);
        let t = field::sc_add(&sig.r, &sig.s, c);
        if bool::from(field::limbs_is_zero(&t, ns)) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let sg = field::scalar_mul_base(c, &sig.s);
        let tp = field::scalar_mul(c, &self.point, &t);
        let point = field::point_add_affine(c, &sg, &tp);
        if point.is_infinity() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let x1 = field::sc_reduce_limbs(&point.x, &c.scalar);
        let rr = field::sc_add(&e, &x1, c);
        if bool::from(field::limbs_eq(&rr, &sig.r, ns)) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }

    /// Verify an SM2 signature over `msg` with [`DEFAULT_ID`].
    pub fn verify_default_id(&self, msg: &[u8], sig: &Sm2Signature) -> CryptoResult<()> {
        self.verify(msg, DEFAULT_ID, sig)
    }

    /// Encrypt `msg` on SM2-P-256 in the OpenSSL-compatible DER form.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn encrypt(&self, msg: &[u8], rng: &mut impl CryptoRng) -> CryptoResult<Vec<u8>> {
        crypt::encrypt(&field::SM2, &self.point, msg, rng)
    }

    /// Encrypt `msg` on SM2-P-256 in the raw `0x04 || x1 || y1 || C3 || C2` form.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn encrypt_raw(&self, msg: &[u8], rng: &mut impl CryptoRng) -> CryptoResult<Vec<u8>> {
        crypt::encrypt_raw(&field::SM2, &self.point, msg, rng)
    }
}

/// SM2-P-256 private key (`1 <= d <= n - 2`).
#[derive(Clone)]
pub struct Sm2PrivateKey {
    d: Limbs,
}

impl core::fmt::Debug for Sm2PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sm2PrivateKey")
            .field("scalar", &"<redacted>")
            .finish()
    }
}

impl Drop for Sm2PrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for Sm2PrivateKey {}

impl PartialEq for Sm2PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(field::limbs_eq(&self.d, &other.d, field::SM2.scalar.limbs))
    }
}

impl Eq for Sm2PrivateKey {}

impl Sm2PrivateKey {
    fn zeroize_secrets(&mut self) {
        self.d.zeroize();
    }

    /// Generate a fresh SM2-P-256 private key uniformly in `[1, n - 2]`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let n_minus_1 = sm2_n_minus_1();
        let ns = field::SM2.scalar.limbs;
        let mut buf = Zeroizing::new([0u8; 32]);
        for _ in 0..128 {
            rng.try_fill_bytes(&mut *buf)?;
            let mut d = field::from_be_bytes(&*buf, 32);
            if bool::from(field::limbs_in_range_1_to(&d, &n_minus_1, ns)) {
                return Ok(Self { d });
            }
            d.zeroize();
        }
        Err(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidScalar,
        ))
    }

    /// Parse a big-endian private scalar (1..=32 bytes, `1 <= d <= n - 2`).
    pub fn from_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.is_empty() || bytes.len() > 32 {
            return Err(CryptoError::InvalidKeySize {
                expected: "1..=32 bytes",
                actual: bytes.len(),
            });
        }
        Self::from_limbs(field::from_be_bytes(bytes, 32))
    }

    pub(crate) fn from_limbs(mut d: Limbs) -> CryptoResult<Self> {
        let n_minus_1 = sm2_n_minus_1();
        if !bool::from(field::limbs_in_range_1_to(
            &d,
            &n_minus_1,
            field::SM2.scalar.limbs,
        )) {
            d.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        Ok(Self { d })
    }

    #[cfg(feature = "alloc")]
    #[allow(dead_code)]
    pub(crate) fn from_bn(mut scalar: Bn) -> CryptoResult<Self> {
        if scalar.limbs.len() > field::SM2.scalar.limbs {
            scalar.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let mut d = field::limbs_zero();
        for (dst, &src) in d.iter_mut().zip(scalar.limbs.iter()) {
            *dst = src;
        }
        scalar.zeroize();
        Self::from_limbs(d)
    }

    pub(crate) fn scalar_limbs(&self) -> &Limbs {
        &self.d
    }

    /// Export the private scalar as 32 big-endian bytes wrapped in [`Zeroizing`].
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        field::to_be_bytes_padded(&self.d, &mut *out);
        out
    }

    /// Derive the corresponding SM2-P-256 public key `[d]G`.
    #[must_use]
    pub fn public_key(&self) -> Sm2PublicKey {
        let point = field::scalar_mul_base(&field::SM2, &self.d);
        Sm2PublicKey { point }
    }

    /// Sign `msg` under user identity `id`.
    #[must_use = "result must be used"]
    pub fn sign(
        &self,
        msg: &[u8],
        id: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Sm2Signature> {
        let c = &field::SM2;
        let ns = c.scalar.limbs;
        let mut one_plus_d = field::sc_add(&self.d, &field::limbs_one(), c);
        let mut inv = field::sc_inv_ct(&one_plus_d, c);
        one_plus_d.zeroize();

        let pub_key = field::scalar_mul_base(c, &self.d);
        let za = match compute_za_on(c, id, &pub_key) {
            Ok(za) => za,
            Err(err) => {
                inv.zeroize();
                return Err(err);
            }
        };
        let e = field::sc_reduce_limbs(&digest_e(&za, msg), &c.scalar);

        for _ in 0..128 {
            let mut k = match sample_k(&c.scalar, rng) {
                Ok(k) => k,
                Err(err) => {
                    inv.zeroize();
                    return Err(err);
                }
            };
            let mut kg = field::scalar_mul_base(c, &k);
            if kg.is_infinity() {
                k.zeroize();
                kg.zeroize();
                continue;
            }
            let x1 = field::sc_reduce_limbs(&kg.x, &c.scalar);
            kg.zeroize();
            let r = field::sc_add(&e, &x1, c);
            if bool::from(field::limbs_is_zero(&r, ns)) {
                k.zeroize();
                continue;
            }
            // t = r + k mod n == 0  =>  restart
            let mut t = field::sc_add(&r, &k, c);
            let t_is_zero = bool::from(field::limbs_is_zero(&t, ns));
            t.zeroize();
            if t_is_zero {
                k.zeroize();
                continue;
            }
            // s = (1+d)^-1 * (k - r d) mod n
            let mut rd = field::sc_mul(&r, &self.d, c);
            let mut k_minus_rd = field::sc_sub(&k, &rd, c);
            let s = field::sc_mul(&inv, &k_minus_rd, c);
            k.zeroize();
            rd.zeroize();
            k_minus_rd.zeroize();
            if bool::from(field::limbs_is_zero(&s, ns)) {
                continue;
            }
            inv.zeroize();
            return Ok(Sm2Signature { r, s });
        }
        inv.zeroize();
        Err(CryptoError::SigningFailed(
            "sm2: failed to produce signature",
        ))
    }

    /// Sign `msg` under [`DEFAULT_ID`].
    #[must_use = "result must be used"]
    pub fn sign_default_id(
        &self,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Sm2Signature> {
        self.sign(msg, DEFAULT_ID, rng)
    }

    /// Decrypt an OpenSSL-compatible DER ciphertext on SM2-P-256.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn decrypt(&self, ct: &[u8]) -> CryptoResult<Vec<u8>> {
        crypt::decrypt(&field::SM2, &self.d, ct)
    }

    /// Decrypt a raw `0x04 || x1 || y1 || C3 || C2` ciphertext on SM2-P-256.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn decrypt_raw(&self, ct: &[u8]) -> CryptoResult<Vec<u8>> {
        crypt::decrypt_raw(&field::SM2, &self.d, ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_stack(s: &str, out: &mut [u8]) -> usize {
        let mut nibble = None;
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
        let mut buf = [0u8; 32];
        let n = decode_hex_stack(s, &mut buf);
        field::from_be_bytes(&buf[..n], 32)
    }

    struct FixedK {
        k: [u8; 32],
        used: bool,
    }
    impl CryptoRng for FixedK {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            if !self.used {
                let n = out.len().min(self.k.len());
                out[..n].copy_from_slice(&self.k[..n]);
                self.used = true;
            } else {
                out.fill(0);
            }
            Ok(())
        }
    }

    /// GM/T 0003.5 sample: d, M = "message digest", ID = "1234567812345678".
    #[test]
    fn gmt_sample_message_digest() {
        let mut d_bytes = [0u8; 32];
        decode_hex_stack(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
            &mut d_bytes,
        );
        let sk = Sm2PrivateKey::from_bytes(&d_bytes).unwrap();
        let mut k_bytes = [0u8; 32];
        decode_hex_stack(
            "59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21",
            &mut k_bytes,
        );
        let msg = b"message digest";

        let pk = sk.public_key();
        let expect_x =
            limbs_hex("09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020");
        let expect_y =
            limbs_hex("CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13");
        assert_eq!(pk.affine_point().x, expect_x, "Px");
        assert_eq!(pk.affine_point().y, expect_y, "Py");

        let mut sec1 = [0u8; 65];
        assert_eq!(pk.to_sec1_into(&mut sec1).unwrap(), 65);
        assert_eq!(Sm2PublicKey::from_sec1_bytes(&sec1).unwrap(), pk);

        let mut rng = FixedK {
            k: k_bytes,
            used: false,
        };
        let sig = sk.sign_default_id(msg, &mut rng).unwrap();

        let expect_r =
            limbs_hex("F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3");
        let expect_s =
            limbs_hex("B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA");
        assert_eq!(sig.r, expect_r, "r");
        assert_eq!(sig.s, expect_s, "s");

        let fixed = sig.to_fixed_bytes().unwrap();
        assert_eq!(Sm2Signature::from_fixed_bytes(&fixed).unwrap(), sig);

        let mut der_buf = [0u8; MAX_DER_SIG_LEN];
        let der_len = sig.to_der_into(&mut der_buf).unwrap();
        assert_eq!(
            sig.to_der_into(&mut der_buf[..der_len - 1]).unwrap_err(),
            CryptoError::BufferTooSmall
        );
        assert_eq!(Sm2Signature::from_der(&der_buf[..der_len]).unwrap(), sig);

        #[cfg(feature = "alloc")]
        {
            assert_eq!(pk.to_sec1_bytes().as_slice(), &sec1);
            assert_eq!(sig.to_der().as_slice(), &der_buf[..der_len]);
            assert_eq!(
                Sm2Signature::from_components(&sig.r_bytes(), &sig.s_bytes()).unwrap(),
                sig
            );
        }

        assert_eq!(pk.verify_default_id(msg, &sig), Ok(()));
        assert_eq!(
            pk.verify_default_id(b"other", &sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    /// Sign/verify roundtrip with generated key and random nonce.
    #[test]
    fn sign_verify_roundtrip() {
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
        let mut rng = CounterRng(0x0bad_c0de_0bad_c0de);
        let sk = Sm2PrivateKey::generate(&mut rng).unwrap();
        let sk_rt = Sm2PrivateKey::from_bytes(&*sk.to_bytes()).unwrap();
        assert_eq!(sk, sk_rt);

        let pk = sk.public_key();
        let msg = b"sm2 roundtrip message";
        let sig = sk.sign_default_id(msg, &mut rng).unwrap();
        assert_eq!(pk.verify_default_id(msg, &sig), Ok(()));
        assert_eq!(
            pk.verify_default_id(b"tampered", &sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    /// ZA for the GM/T sample identity/public key.
    #[test]
    fn za_known_value() {
        let mut d_bytes = [0u8; 32];
        decode_hex_stack(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
            &mut d_bytes,
        );
        let sk = Sm2PrivateKey::from_bytes(&d_bytes).unwrap();
        let pk = sk.public_key();
        let za = pk.compute_za(DEFAULT_ID).unwrap();
        let mut expect = [0u8; 32];
        decode_hex_stack(
            "B2E14C5C79C6DF5B85F4FE7ED8DB7A262B9DA7E07CCB0EA9F4747B8CCDA8A4F3",
            &mut expect,
        );
        assert_eq!(za, expect, "ZA");

        // ENTL is a u16 bit length: 8191 bytes is the maximum, 8192 overflows.
        let id_max = [0u8; 8191];
        assert!(pk.compute_za(&id_max).is_ok());
        let id_over = [0u8; 8192];
        assert_eq!(
            pk.compute_za(&id_over).unwrap_err(),
            CryptoError::InvalidLength
        );
        assert_eq!(
            pk.verify(
                b"m",
                &id_over,
                &Sm2Signature::from_limbs(field::limbs_one(), field::limbs_one()).unwrap()
            )
            .unwrap_err(),
            CryptoError::InvalidLength
        );
    }

    #[test]
    fn compressed_sec1_roundtrip() {
        let mut d_bytes = [0u8; 32];
        decode_hex_stack(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
            &mut d_bytes,
        );
        let pk = Sm2PrivateKey::from_bytes(&d_bytes).unwrap().public_key();
        let mut uncompressed = [0u8; 65];
        assert_eq!(pk.to_sec1_into(&mut uncompressed).unwrap(), 65);
        let y_odd = bool::from(field::limbs_is_odd(&pk.affine_point().y));
        let mut compressed = [0u8; 33];
        compressed[0] = if y_odd { 0x03 } else { 0x02 };
        compressed[1..].copy_from_slice(&uncompressed[1..33]);
        assert_eq!(Sm2PublicKey::from_sec1_bytes(&compressed).unwrap(), pk);
        compressed[0] ^= 0x01;
        assert_ne!(Sm2PublicKey::from_sec1_bytes(&compressed).unwrap(), pk);
        // A 65-byte buffer tagged 0x02 is not a compressed point.
        let mut wide = [0u8; 65];
        wide[0] = 0x02;
        wide[1..].copy_from_slice(&uncompressed[1..]);
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&wide).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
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
    fn broken_rng_returns_error_on_keygen_sign_and_encrypt() {
        let mut d_bytes = [0u8; 32];
        decode_hex_stack(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
            &mut d_bytes,
        );
        let sk = Sm2PrivateKey::from_bytes(&d_bytes).unwrap();
        let pk = sk.public_key();
        let msg = b"broken rng must fail";
        let expected_keygen_err = CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar);
        let expected_err = CryptoError::SigningFailed("sm2: failed to sample nonce");

        for bad_byte in [0x00u8, 0xffu8] {
            let mut gen_rng = StagedRng {
                invalid_draws: 128,
                invalid_byte: bad_byte,
                valid_byte: 0x01,
                calls: 0,
            };
            assert_eq!(
                Sm2PrivateKey::generate(&mut gen_rng).unwrap_err(),
                expected_keygen_err
            );
            assert_eq!(gen_rng.calls, 128);

            let mut rng = StagedRng {
                invalid_draws: 128,
                invalid_byte: bad_byte,
                valid_byte: 0x01,
                calls: 0,
            };
            assert_eq!(sk.sign_default_id(msg, &mut rng).unwrap_err(), expected_err);
            assert_eq!(rng.calls, 128);
        }

        let mut boundary_sign = StagedRng {
            invalid_draws: 127,
            invalid_byte: 0x00,
            valid_byte: 0x01,
            calls: 0,
        };
        let sig = sk.sign_default_id(msg, &mut boundary_sign).unwrap();
        assert_eq!(boundary_sign.calls, 128);
        assert_eq!(pk.verify_default_id(msg, &sig), Ok(()));

        #[cfg(feature = "alloc")]
        {
            for bad_byte in [0x00u8, 0xffu8] {
                let mut r1 = StagedRng {
                    invalid_draws: 128,
                    invalid_byte: bad_byte,
                    valid_byte: 0x01,
                    calls: 0,
                };
                assert_eq!(pk.encrypt_raw(msg, &mut r1).unwrap_err(), expected_err);
                assert_eq!(r1.calls, 128);

                let mut r2 = StagedRng {
                    invalid_draws: 128,
                    invalid_byte: bad_byte,
                    valid_byte: 0x01,
                    calls: 0,
                };
                assert_eq!(pk.encrypt(msg, &mut r2).unwrap_err(), expected_err);
                assert_eq!(r2.calls, 128);
            }

            let mut boundary_enc = StagedRng {
                invalid_draws: 127,
                invalid_byte: 0x00,
                valid_byte: 0x01,
                calls: 0,
            };
            let ct = pk.encrypt(msg, &mut boundary_enc).unwrap();
            assert_eq!(boundary_enc.calls, 128);
            assert_eq!(sk.decrypt(&ct).unwrap(), msg);
        }
    }

    #[test]
    fn sign_k_minus_rd_wrap_and_nowrap_cases() {
        let c = &field::SM2;
        let d = limbs_hex("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let sk = Sm2PrivateKey::from_limbs(d).unwrap();
        let pk = sk.public_key();
        let msg = b"sm2 wrap-around regression message";
        let za = pk.compute_za(DEFAULT_ID).unwrap();
        let e = field::sc_reduce_limbs(&digest_e(&za, msg), &c.scalar);
        let inv_ref = field::sc_inv_ct(&field::sc_add(&d, &field::limbs_one(), c), c);

        // Case 1: tiny k = 1 guarantees k < (r * d mod n) wrap-around.
        let k_wrap = field::limbs_one();
        // Case 2: huge k = n - 2 guarantees k >= (r * d mod n) without wrap-around.
        let mut two = field::limbs_zero();
        two[0] = 2;
        let k_nowrap = field::sc_sub(&field::limbs_zero(), &two, c);

        for (expect_wrap, k) in [(true, k_wrap), (false, k_nowrap)] {
            let kg = field::scalar_mul_base(c, &k);
            let expect_r = field::sc_add(&e, &field::sc_reduce_limbs(&kg.x, &c.scalar), c);
            let rd = field::sc_mul(&expect_r, &d, c);
            assert_eq!(
                bool::from(field::limbs_lt(&k, &rd, c.scalar.limbs)),
                expect_wrap,
                "wrap predicate mismatch"
            );

            let k_minus_rd = field::sc_sub(&k, &rd, c);
            let expect_s = field::sc_mul(&inv_ref, &k_minus_rd, c);

            let mut k_bytes = [0u8; 32];
            field::to_be_bytes_padded(&k, &mut k_bytes);
            let mut rng = FixedK {
                k: k_bytes,
                used: false,
            };
            let sig = sk.sign_default_id(msg, &mut rng).unwrap();
            assert_eq!(sig.r, expect_r, "r mismatch (wrap={expect_wrap})");
            assert_eq!(sig.s, expect_s, "s mismatch (wrap={expect_wrap})");
            assert_eq!(pk.verify_default_id(msg, &sig), Ok(()));
        }
    }

    #[test]
    fn private_key_validation_debug_and_zeroize() {
        assert!(core::mem::needs_drop::<Sm2PrivateKey>());

        let c = &field::SM2;
        let n_minus_1 = sm2_n_minus_1();
        let n_minus_2 = field::sc_sub(&n_minus_1, &field::limbs_one(), c);

        // Reject empty and > 32 bytes.
        assert_eq!(
            Sm2PrivateKey::from_bytes(&[]).unwrap_err(),
            CryptoError::InvalidKeySize {
                expected: "1..=32 bytes",
                actual: 0,
            }
        );
        assert_eq!(
            Sm2PrivateKey::from_bytes(&[1u8; 33]).unwrap_err(),
            CryptoError::InvalidKeySize {
                expected: "1..=32 bytes",
                actual: 33,
            }
        );

        // Reject d = 0, n - 1, n.
        for bad_d in [field::limbs_zero(), n_minus_1, c.scalar.m] {
            assert_eq!(
                Sm2PrivateKey::from_limbs(bad_d).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
        }
        let mut nm1_bytes = [0u8; 32];
        field::to_be_bytes_padded(&n_minus_1, &mut nm1_bytes);
        assert_eq!(
            Sm2PrivateKey::from_bytes(&nm1_bytes).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
        );

        #[cfg(feature = "alloc")]
        {
            let bn_c = sm2_curve();
            let bn_nm1 = bn_c.n.sub(&Bn::one()).unwrap();
            for bad_d in [
                Bn::zero(),
                bn_nm1.clone(),
                bn_c.n.clone(),
                bn_c.n.add(&bn_nm1),
                bn_c.n.add(&bn_c.n),
            ] {
                assert_eq!(
                    Sm2PrivateKey::from_bn(bad_d).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
            }
        }

        // Accept exact boundaries d = 1 and d = n - 2.
        let sk_min = Sm2PrivateKey::from_bytes(&[1]).unwrap();
        assert_eq!(sk_min.to_bytes()[31], 1);
        let mut nm2_bytes = [0u8; 32];
        field::to_be_bytes_padded(&n_minus_2, &mut nm2_bytes);
        let sk_max = Sm2PrivateKey::from_bytes(&nm2_bytes).unwrap();
        assert_ne!(sk_min, sk_max);

        // Redacted Debug and zeroize on scalar.
        let d = limbs_hex("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let mut sk = Sm2PrivateKey::from_limbs(d).unwrap();
        let pk = sk.public_key();
        #[cfg(feature = "alloc")]
        {
            let formatted = alloc::format!("{sk:?}");
            assert_eq!(formatted, "Sm2PrivateKey { scalar: \"<redacted>\" }");
            for &limb in &d[..4] {
                assert!(!formatted.contains(&alloc::format!("{limb}")));
                assert!(!formatted.contains(&alloc::format!("{limb:x}")));
            }
            assert_eq!(
                alloc::format!("{pk:?}"),
                "Sm2PublicKey { curve: \"SM2-P-256\" }"
            );
        }
        let _ = pk;

        assert_ne!(sk.d, field::limbs_zero());
        sk.zeroize_secrets();
        assert_eq!(sk.d, field::limbs_zero());
    }

    #[test]
    fn public_key_and_signature_validation() {
        let c = &field::SM2;
        let s = c.field.limbs;
        let p = &c.field.m;
        let mut d_bytes = [0u8; 32];
        decode_hex_stack(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
            &mut d_bytes,
        );
        let sk = Sm2PrivateKey::from_bytes(&d_bytes).unwrap();
        let pk = sk.public_key();

        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&[]).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
        );
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&[0x00]).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
        );
        let mut bad_sec1 = [0u8; 65];
        pk.to_sec1_into(&mut bad_sec1).unwrap();
        bad_sec1[0] = 0x02;
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&bad_sec1).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
        );
        let mut off_curve = [0u8; 65];
        pk.to_sec1_into(&mut off_curve).unwrap();
        off_curve[64] ^= 0x01;
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&off_curve).unwrap_err(),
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
                let rhs_d = field::mod_add(&field::mod_add(&x3_d, &ax_d, p, s), &c.b_domain, p, s);
                let y_d = field::fe_sqrt_ct(&rhs_d, c);
                if bool::from(field::limbs_eq(&field::fe_sqr(&y_d, c), &rhs_d, s)) {
                    Some((x, field::fe_from_domain(&y_d, c)))
                } else {
                    None
                }
            })
            .expect("SM2-P-256 has a small-x point");

        let mut canonical = [0u8; 65];
        canonical[0] = 0x04;
        field::to_be_bytes_padded(&x_small, &mut canonical[1..33]);
        field::to_be_bytes_padded(&y_valid, &mut canonical[33..65]);
        assert!(Sm2PublicKey::from_sec1_bytes(&canonical).is_ok());

        let mut x_plus_p = field::limbs_zero();
        let mut carry = 0u64;
        for j in 0..s {
            let (v1, c1) = x_small[j].overflowing_add(p[j]);
            let (v2, c2) = v1.overflowing_add(carry);
            x_plus_p[j] = v2;
            carry = (c1 as u64) | (c2 as u64);
        }
        assert_eq!(carry, 0);
        let mut non_canonical = [0u8; 65];
        non_canonical[0] = 0x04;
        field::to_be_bytes_padded(&x_plus_p, &mut non_canonical[1..33]);
        field::to_be_bytes_padded(&y_valid, &mut non_canonical[33..65]);
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&non_canonical).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
        );
        assert_eq!(
            Sm2PublicKey::from_affine(AffinePoint::infinity()).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::InvalidPoint)
        );
        assert_eq!(Sm2PublicKey::from_affine(*pk.affine_point()).unwrap(), pk);

        // Signature parsing validation.
        assert_eq!(
            Sm2Signature::from_components(&[], &[1]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::InvalidEncoding)
        );
        assert_eq!(
            Sm2Signature::from_components(&[1], &[]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::InvalidEncoding)
        );
        assert_eq!(
            Sm2Signature::from_components(&[0; 32], &[1]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            Sm2Signature::from_components(&[1], &[0; 32]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            Sm2Signature::from_components(&[1u8; 33], &[1]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            Sm2Signature::from_fixed_bytes(&[1u8; 63]).unwrap_err(),
            CryptoError::InvalidLength
        );
        assert_eq!(
            Sm2Signature::from_fixed_bytes(&[0u8; 64]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            Sm2Signature::from_der(&[]).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::UnexpectedTag)
        );
        assert_eq!(
            Sm2Signature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );

        // Signature with r >= n is rejected by verify with AuthenticationFailed.
        let oob_sig = Sm2Signature::from_limbs(c.scalar.m, field::limbs_one()).unwrap();
        assert_eq!(
            pk.verify_default_id(b"msg", &oob_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
