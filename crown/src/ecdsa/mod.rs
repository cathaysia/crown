#![forbid(unsafe_code)]
//! ECDSA over P-256 / P-384 / P-521 (FIPS 186-4 / RFC 6979).
//!
//! Signature is represented by [`EcdsaSignature`] (`(r, s)` with raw FIPS 186-4
//! semantics — low-`s` normalization is not forced) and supports ASN.1 DER
//! ([`EcdsaSignature::to_der`] / [`EcdsaSignature::from_der`]) and fixed-width
//! IEEE P1363 encoding ([`EcdsaSignature::to_fixed_bytes`] /
//! [`EcdsaSignature::from_fixed_bytes`]).
//!
//! Randomized signing draws nonces from a caller-supplied [`CryptoRng`] via
//! [`EcdsaPrivateKey::sign`] and [`EcdsaPrivateKey::sign_prehash`];
//! deterministic RFC 6979 signing is built in via
//! [`EcdsaPrivateKey::sign_deterministic`] and
//! [`EcdsaPrivateKey::sign_prehash_deterministic`].
//!
//! Digest selection follows the usual pairing: P-256/SHA-256,
//! P-384/SHA-384, P-521/SHA-512, though any supported [`DigestId`] may be
//! used with any curve.

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha256::sum256;
use crate::hash::sha512::{sum384, sum512};
use crate::hash::Hash;
use crate::internal::bn::Bn;
use crate::internal::ec::{
    curve, decode_der_sig, decode_strict_sec1, encode_der_sig, generator, mul_base, Curve, Point,
};
use crate::mac::hmac::{MaybeMarshalable, HMAC};
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;

pub use crate::internal::ec::CurveId;

use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Maximum coordinate / scalar width in bytes across supported curves (P-521).
const MAX_FIELD_BYTES: usize = 66;

/// Hash algorithm used to digest the message before signing/verifying.
/// Mirrors the digest set OpenSSL's default provider registers for
/// ECDSA/DSA signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestId {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Sm3,
    Ripemd160,
}

/// Compute the digest of `msg` under `id`.
pub fn digest(id: DigestId, msg: &[u8]) -> Vec<u8> {
    match id {
        DigestId::Sha1 => crate::hash::sha1::sum(msg).to_vec(),
        DigestId::Sha224 => crate::hash::sha256::sum224(msg).to_vec(),
        DigestId::Sha256 => sum256(msg).to_vec(),
        DigestId::Sha384 => sum384(msg).to_vec(),
        DigestId::Sha512 => sum512(msg).to_vec(),
        DigestId::Sha3_224 => crate::hash::sha3::sum224(msg).to_vec(),
        DigestId::Sha3_256 => crate::hash::sha3::sum256(msg).to_vec(),
        DigestId::Sha3_384 => crate::hash::sha3::sum384(msg).to_vec(),
        DigestId::Sha3_512 => crate::hash::sha3::sum512(msg).to_vec(),
        DigestId::Sm3 => crate::hash::sm3::sum_sm3(msg).to_vec(),
        DigestId::Ripemd160 => crate::hash::ripemd160::sum_ripemd160(msg).to_vec(),
    }
}

/// Write `x` in big-endian form left-padded to `out.len()` bytes without
/// branching on `x`'s byte length.
fn write_bn_be_padded(x: &Bn, out: &mut [u8]) {
    let len = out.len();
    debug_assert!(x.byte_len() <= len);
    for i in 0..len {
        let limb = x.limbs.get(i / 8).copied().unwrap_or(0);
        out[len - 1 - i] = (limb >> ((i % 8) * 8)) as u8;
    }
}

/// An ECDSA signature `(r, s)` with non-zero components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdsaSignature {
    r: Bn,
    s: Bn,
}

impl EcdsaSignature {
    /// Construct a signature from big-endian `r` and `s` component byte slices.
    /// Rejects empty or zero components.
    pub fn from_components(r: &[u8], s: &[u8]) -> CryptoResult<Self> {
        if r.is_empty() || s.is_empty() {
            return Err(CryptoError::InvalidParameterStr(
                "ecdsa: empty signature component",
            ));
        }
        Self::from_bn(Bn::from_be_bytes(r), Bn::from_be_bytes(s))
    }

    pub(crate) fn from_bn(r: Bn, s: Bn) -> CryptoResult<Self> {
        if r.is_zero() || s.is_zero() {
            return Err(CryptoError::InvalidParameterStr(
                "ecdsa: zero signature component",
            ));
        }
        Ok(Self { r, s })
    }

    /// Minimal big-endian byte representation of `r`.
    pub fn r_bytes(&self) -> Vec<u8> {
        self.r.to_be_bytes()
    }

    /// Minimal big-endian byte representation of `s`.
    pub fn s_bytes(&self) -> Vec<u8> {
        self.s.to_be_bytes()
    }

    /// Encode as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub fn to_der(&self) -> Vec<u8> {
        encode_der_sig(&self.r, &self.s)
    }

    /// Decode from canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`,
    /// rejecting zero `r` or `s`.
    pub fn from_der(der: &[u8]) -> CryptoResult<Self> {
        let (r, s) = decode_der_sig(der)?;
        Self::from_bn(r, s)
    }

    /// Encode as fixed-width `r || s` (IEEE P1363), each padded to
    /// `curve_id.field_bytes()`. Returns an error if `r` or `s` exceeds the
    /// curve's field width.
    pub fn to_fixed_bytes(&self, curve_id: CurveId) -> CryptoResult<Vec<u8>> {
        let width = curve_id.field_bytes();
        if self.r.byte_len() > width || self.s.byte_len() > width {
            return Err(CryptoError::InvalidParameterStr(
                "ecdsa: signature component exceeds curve width",
            ));
        }
        let mut out = vec![0u8; 2 * width];
        write_bn_be_padded(&self.r, &mut out[..width]);
        write_bn_be_padded(&self.s, &mut out[width..]);
        Ok(out)
    }

    /// Decode from fixed-width `r || s` (exact length `2 * curve_id.field_bytes()`),
    /// rejecting zero `r` or `s`.
    pub fn from_fixed_bytes(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Self> {
        let width = curve_id.field_bytes();
        if bytes.len() != 2 * width {
            return Err(CryptoError::InvalidLength);
        }
        Self::from_bn(
            Bn::from_be_bytes(&bytes[..width]),
            Bn::from_be_bytes(&bytes[width..]),
        )
    }
}

/// Validated ECDSA public key bound to a [`CurveId`].
#[derive(Clone, PartialEq, Eq)]
pub struct EcdsaPublicKey {
    curve: CurveId,
    point: Point,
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
    pub fn curve(&self) -> CurveId {
        self.curve
    }

    /// Decode a strict SEC1 point on `curve_id` in either uncompressed
    /// (`0x04 || x || y`) or compressed (`0x02`/`0x03 || x`) form, rejecting
    /// infinity, non-canonical coordinates (`>= p`), quadratic non-residues,
    /// and off-curve points.
    pub fn from_sec1_bytes(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Self> {
        let c = curve(curve_id);
        let point = decode_strict_sec1(&c, bytes)?;
        Ok(Self {
            curve: curve_id,
            point,
        })
    }

    /// Encode this public key in uncompressed SEC1 form (`0x04 || x || y`).
    pub fn to_sec1_bytes(&self) -> Vec<u8> {
        let width = self.curve.field_bytes();
        let mut out = vec![0u8; 1 + 2 * width];
        out[0] = 0x04;
        write_bn_be_padded(&self.point.x, &mut out[1..1 + width]);
        write_bn_be_padded(&self.point.y, &mut out[1 + width..]);
        out
    }

    #[cfg(test)]
    pub(crate) fn from_point(curve_id: CurveId, point: Point) -> CryptoResult<Self> {
        let c = curve(curve_id);
        if point.is_infinity() {
            return Err(CryptoError::InvalidParameterStr("ecdsa: point at infinity"));
        }
        if !point.x.lt(&c.p) || !point.y.lt(&c.p) {
            return Err(CryptoError::InvalidParameterStr(
                "ecdsa: non-canonical point coordinate",
            ));
        }
        if !point.is_on_curve(&c) {
            return Err(CryptoError::InvalidParameterStr(
                "ecdsa: point not on curve",
            ));
        }
        Ok(Self {
            curve: curve_id,
            point,
        })
    }

    /// Verify `sig` over `msg` hashed with `digest_id`.
    /// Returns `Err(CryptoError::AuthenticationFailed)` if the signature is invalid.
    pub fn verify(
        &self,
        digest_id: DigestId,
        msg: &[u8],
        sig: &EcdsaSignature,
    ) -> CryptoResult<()> {
        let h = digest(digest_id, msg);
        self.verify_prehash(&h, sig)
    }

    /// Verify `sig` over an already-computed `digest_bytes`.
    /// Returns `Err(CryptoError::AuthenticationFailed)` if the signature is invalid.
    pub fn verify_prehash(&self, digest_bytes: &[u8], sig: &EcdsaSignature) -> CryptoResult<()> {
        let c = curve(self.curve);
        let n = &c.n;
        if self.point.is_infinity() || !self.point.is_on_curve(&c) {
            return Err(CryptoError::AuthenticationFailed);
        }
        if sig.r.is_zero() || !sig.r.lt(n) || sig.s.is_zero() || !sig.s.lt(n) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let e = bits2int_mod(digest_bytes, n);

        let w = sig
            .s
            .mod_inverse(n)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let u1 = e.modmul(&w, n);
        let u2 = sig.r.modmul(&w, n);

        let g = generator(&c);
        let p1 = g.mul_with(&c, &u1);
        let p2 = self.point.mul_with(&c, &u2);
        let x = p1.add_with(&c, &p2);
        if x.is_infinity() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let v = x.x.modulus(n);
        if v == sig.r {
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
    scalar: Bn,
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

impl PartialEq for EcdsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        if self.curve != other.curve {
            return false;
        }
        let width = self.curve.field_bytes();
        let mut a = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
        let mut b = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
        write_bn_be_padded(&self.scalar, &mut a[..width]);
        write_bn_be_padded(&other.scalar, &mut b[..width]);
        constant_time_eq(&a[..width], &b[..width])
    }
}

impl Eq for EcdsaPrivateKey {}

impl EcdsaPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.scalar.zeroize();
    }

    /// Generate a fresh private key on `curve_id` using `rng`.
    pub fn generate(curve_id: CurveId, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let c = curve(curve_id);
        let buf_len = curve_id.field_bytes();
        let n_bits = c.n.bit_len();
        let excess_bits = buf_len * 8 - n_bits;
        let mut buf = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
        let slice = &mut buf[..buf_len];
        for _ in 0..128 {
            rng.try_fill_bytes(slice)?;
            if excess_bits > 0 {
                slice[0] &= 0xffu8 >> excess_bits;
            }
            let mut d = Bn::from_be_bytes(slice);
            if d.ct_in_range_1_to(&c.n) {
                return Ok(Self {
                    curve: curve_id,
                    scalar: d,
                });
            }
            d.zeroize();
        }
        Err(CryptoError::StrError("ecdsa: failed to sample private key"))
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
        Self::from_bn(curve_id, Bn::from_be_bytes(bytes))
    }

    pub(crate) fn from_bn(curve_id: CurveId, mut scalar: Bn) -> CryptoResult<Self> {
        let c = curve(curve_id);
        if !scalar.ct_in_range_1_to(&c.n) {
            scalar.zeroize();
            return Err(CryptoError::StrError("ecdsa: private key out of range"));
        }
        Ok(Self {
            curve: curve_id,
            scalar,
        })
    }

    /// Serialize the private scalar as big-endian bytes padded to `self.curve().field_bytes()`.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let width = self.curve.field_bytes();
        let mut out = Zeroizing::new(vec![0u8; width]);
        write_bn_be_padded(&self.scalar, &mut out);
        out
    }

    /// Curve identifier bound to this private key.
    pub fn curve(&self) -> CurveId {
        self.curve
    }

    /// Derive the corresponding [`EcdsaPublicKey`] (`d * G`).
    pub fn public_key(&self) -> EcdsaPublicKey {
        let c = curve(self.curve);
        let point = mul_base(&c, &self.scalar);
        EcdsaPublicKey {
            curve: self.curve,
            point,
        }
    }

    /// Sign `msg` hashed with `digest_id` using a random nonce from `rng`.
    pub fn sign(
        &self,
        digest_id: DigestId,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<EcdsaSignature> {
        let h = digest(digest_id, msg);
        self.sign_prehash(&h, rng)
    }

    /// Sign an already-computed `digest_bytes` (FIPS 186-4: leftmost `min(N, outlen)`
    /// bits reduced mod `n`) using a random nonce from `rng`.
    pub fn sign_prehash(
        &self,
        digest_bytes: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<EcdsaSignature> {
        let c = curve(self.curve);
        let n = &c.n;
        if !self.scalar.ct_in_range_1_to(n) {
            return Err(CryptoError::StrError("ecdsa: private key out of range"));
        }
        let e_mod = bits2int_mod(digest_bytes, n);

        for _ in 0..128 {
            let k = Zeroizing::new(sample_k(n, rng)?);
            if let Some((r, s)) = sign_with_k(&c, &self.scalar, &e_mod, &k)? {
                return Ok(EcdsaSignature { r, s });
            }
        }
        Err(CryptoError::StrError("ecdsa: failed to produce signature"))
    }

    /// Deterministically sign `msg` under `digest_id` per RFC 6979.
    pub fn sign_deterministic(
        &self,
        digest_id: DigestId,
        msg: &[u8],
    ) -> CryptoResult<EcdsaSignature> {
        let h = digest(digest_id, msg);
        self.sign_prehash_deterministic(digest_id, &h)
    }

    /// Deterministically sign an already-computed `digest_bytes` per RFC 6979.
    ///
    /// `digest_id` selects the underlying HMAC hash function for RFC 6979 §3.2
    /// and should match the hash used to compute `digest_bytes`.
    pub fn sign_prehash_deterministic(
        &self,
        digest_id: DigestId,
        digest_bytes: &[u8],
    ) -> CryptoResult<EcdsaSignature> {
        let (r, s) = match digest_id {
            DigestId::Sha1 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha1::new,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha224 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha256::new224,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha256 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha256::new256,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha384 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha512::new384,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha512 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha512::new512,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha3_224 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new224,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha3_256 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new256,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha3_384 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new384,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sha3_512 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sha3::new512,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Sm3 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::sm3::new_sm3,
                &self.scalar,
                digest_bytes,
            ),
            DigestId::Ripemd160 => sign_digest_rfc6979_with(
                self.curve,
                crate::hash::ripemd160::new_ripemd160,
                &self.scalar,
                digest_bytes,
            ),
        }?;
        Ok(EcdsaSignature { r, s })
    }
}

/// RFC 6979 §2.3.2: convert bit string `b` into an integer of at most `qlen`
/// bits (keeping the leftmost `qlen` bits when `8 * b.len() > qlen`).
fn rfc6979_bits2int(b: &[u8], qlen: usize) -> Bn {
    let blen = b.len() * 8;
    if blen <= qlen {
        return Bn::from_be_bytes(b);
    }
    let take_bytes = qlen.div_ceil(8);
    let excess = take_bytes * 8 - qlen;
    if excess == 0 {
        return Bn::from_be_bytes(&b[..take_bytes]);
    }
    let mut shifted = Zeroizing::new(vec![0u8; take_bytes]);
    let mut carry = 0u8;
    for i in 0..take_bytes {
        let byte = b[i];
        shifted[i] = (byte >> excess) | carry;
        carry = byte << (8 - excess);
    }
    Bn::from_be_bytes(&shifted)
}

/// RFC 6979 §2.3.3: encode integer `x` in `[0, n-1]` as exactly `rlen`
/// big-endian octets without branching on `x`'s byte length.
fn int2octets(x: &Bn, rlen: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; rlen]);
    write_bn_be_padded(x, &mut out);
    out
}

/// FIPS 186-4 B.2 / RFC 6979 §2.3.4: `e = bits2int(hash) mod n`.
fn bits2int_mod(hash: &[u8], n: &Bn) -> Bn {
    rfc6979_bits2int(hash, n.bit_len()).modulus(n)
}

/// Sample `k` uniformly in `[1, n-1]`.
fn sample_k(n: &Bn, rng: &mut impl CryptoRng) -> CryptoResult<Bn> {
    let n_bits = n.bit_len();
    let buf_len = n_bits.div_ceil(8);
    let excess_bits = buf_len * 8 - n_bits;
    let mut buf = Zeroizing::new([0u8; MAX_FIELD_BYTES]);
    let slice = &mut buf[..buf_len];
    for _ in 0..128 {
        rng.try_fill_bytes(slice)?;
        if excess_bits > 0 {
            slice[0] &= 0xffu8 >> excess_bits;
        }
        let mut k = Bn::from_be_bytes(slice);
        if k.ct_in_range_1_to(n) {
            return Ok(k);
        }
        k.zeroize();
    }
    Err(CryptoError::StrError("ecdsa: failed to sample nonce"))
}

/// Compute `(r, s)` for a validated nonce `k` in `[1, n-1]` and validated
/// private scalar `d` in `[1, n-1]` using constant-time scalar math.
/// Returns `Ok(None)` when `r == 0` or `s == 0` so the caller can retry.
fn sign_with_k(c: &Curve, d: &Bn, e_mod: &Bn, k: &Bn) -> CryptoResult<Option<(Bn, Bn)>> {
    let n = &c.n;
    let r_point = mul_base(c, k);
    if r_point.is_infinity() {
        return Ok(None);
    }
    let r = r_point.x.modulus(n);
    if r.is_zero() {
        return Ok(None);
    }
    // s = k^{-1} * (e + r * d) mod n
    let kinv = Zeroizing::new(k.mod_inv_prime_consttime(n)?);
    let rd = Zeroizing::new(r.mod_mul_odd_consttime(d, n)?);
    let num = Zeroizing::new(e_mod.add_mod_consttime(&rd, n));
    let s = kinv.mod_mul_odd_consttime(&num, n)?;
    if s.is_zero() {
        return Ok(None);
    }
    Ok(Some((r, s)))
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
fn sign_digest_rfc6979_with<const HLEN: usize, H, F>(
    curve_id: CurveId,
    hash_fn: F,
    d: &Bn,
    digest_bytes: &[u8],
) -> CryptoResult<(Bn, Bn)>
where
    H: Hash<HLEN> + MaybeMarshalable,
    F: Fn() -> H + Copy,
{
    let c = curve(curve_id);
    let n = &c.n;
    if !d.ct_in_range_1_to(n) {
        return Err(CryptoError::StrError("ecdsa: private key out of range"));
    }

    let qlen = n.bit_len();
    let rlen = qlen.div_ceil(8);
    let e_mod = bits2int_mod(digest_bytes, n);

    // §3.2 (a): x_octets = int2octets(x), h1_octets = bits2octets(h1)
    let x_octets = int2octets(d, rlen);
    let h1_octets = int2octets(&e_mod, rlen);

    // §3.2 (b)-(c)
    let mut v = Zeroizing::new([0x01u8; HLEN]);
    let mut k_key = Zeroizing::new([0x00u8; HLEN]);

    // §3.2 (d)-(e)
    *k_key = hmac_pieces(hash_fn, &*k_key, &[&*v, &[0x00], &x_octets, &h1_octets]);
    *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);

    // §3.2 (f)-(g)
    *k_key = hmac_pieces(hash_fn, &*k_key, &[&*v, &[0x01], &x_octets, &h1_octets]);
    *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);

    // §3.2 (h)
    for _ in 0..128 {
        let mut t = Zeroizing::new(Vec::with_capacity(rlen + HLEN));
        while t.len() < rlen {
            *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);
            t.extend_from_slice(&*v);
        }

        let k = Zeroizing::new(rfc6979_bits2int(&t, qlen));
        if k.ct_in_range_1_to(n) {
            if let Some(sig) = sign_with_k(&c, d, &e_mod, &k)? {
                return Ok(sig);
            }
        }

        *k_key = hmac_pieces(hash_fn, &*k_key, &[&*v, &[0x00]]);
        *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);
    }

    Err(CryptoError::StrError("ecdsa: failed to produce signature"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    fn hex_bytes(s: &str) -> Vec<u8> {
        let mut s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if s.len() % 2 == 1 {
            s.insert(0, '0');
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn bn_hex(s: &str) -> Bn {
        Bn::from_be_bytes(&hex_bytes(s))
    }

    fn sk_hex(curve_id: CurveId, s: &str) -> EcdsaPrivateKey {
        EcdsaPrivateKey::from_bytes(curve_id, &hex_bytes(s)).unwrap()
    }

    fn padded(b: &Bn, n: usize) -> Vec<u8> {
        crate::internal::ec::coord_padded(b, n)
    }

    /// Rng that yields a single pre-chosen nonce (RFC 6979 `k`).
    struct FixedK {
        k: Vec<u8>,
        used: bool,
    }
    impl CryptoRng for FixedK {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            if !self.used {
                let n = out.len().min(self.k.len());
                let off = self.k.len().saturating_sub(out.len());
                if self.k.len() >= out.len() {
                    out[..n].copy_from_slice(&self.k[off..off + n]);
                } else {
                    let start = out.len() - self.k.len();
                    out[start..].copy_from_slice(&self.k);
                }
                self.used = true;
            } else {
                for b in out.iter_mut() {
                    *b = 0;
                }
            }
            Ok(())
        }
    }

    fn fixed_k(k: &Bn, order_bytes: usize) -> FixedK {
        FixedK {
            k: padded(k, order_bytes),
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
        let k = bn_hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
        let expect = EcdsaSignature::from_bn(
            bn_hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
            bn_hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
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
        let k = bn_hex("D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0");
        let expect = EcdsaSignature::from_bn(
            bn_hex("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367"),
            bn_hex("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083"),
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
        let k = bn_hex(
            "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA
             2907E3E83BA95368623B8C4686915CF9",
        );
        let expect = EcdsaSignature::from_bn(
            bn_hex(
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C
                 81A648152E44ACF96E36DD1E80FABE46",
            ),
            bn_hex(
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
        let k = bn_hex(
            "015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092AD
             A71F4A459BC0DA98ADB95837DB8312EA",
        );
        let expect = EcdsaSignature::from_bn(
            bn_hex(
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB
                 0542A7F0812998DA8F1DD3CA3CF023DB",
            ),
            bn_hex(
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
        let k = bn_hex(
            "1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F1019
             8B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBF
             FD3",
        );
        let expect = EcdsaSignature::from_bn(
            bn_hex(
                "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1
                 74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E37
                 7FA",
            ),
            bn_hex(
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
            let sk = EcdsaPrivateKey::generate(cid, &mut rng).unwrap();
            assert_eq!(sk.curve(), cid);
            let sk_rt = EcdsaPrivateKey::from_bytes(cid, &sk.to_bytes()).unwrap();
            assert_eq!(sk_rt, sk);

            let pk = sk.public_key();
            assert_eq!(pk.curve(), cid);
            let pk_rt = EcdsaPublicKey::from_sec1_bytes(cid, &pk.to_sec1_bytes()).unwrap();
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
            let h: Vec<u8> = (0..digest_len)
                .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
                .collect();
            let sig = sk.sign_prehash(&h, &mut rng).unwrap();
            pk.verify_prehash(&h, &sig).unwrap();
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

        // Message-level sign, digest-level verify.
        let k = bn_hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
        let mut rng = fixed_k(&k, 32);
        let sig = sk.sign(DigestId::Sha256, msg, &mut rng).unwrap();
        let h = digest(DigestId::Sha256, msg);
        pk.verify_prehash(&h, &sig).unwrap();
        pk.verify(DigestId::Sha256, msg, &sig).unwrap();

        // Digest-level sign, message-level verify.
        let mut rng = CounterRng(0xfeed_face_dead_beef);
        let sig2 = sk.sign_prehash(&h, &mut rng).unwrap();
        pk.verify(DigestId::Sha256, msg, &sig2).unwrap();
        pk.verify_prehash(&h, &sig2).unwrap();
    }

    /// `verify_prehash` must reject a corrupted or truncated digest.
    #[test]
    fn verify_prehash_rejects_corrupted_digest() {
        let sk = sk_hex(
            CurveId::P256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
        );
        let pk = sk.public_key();
        let mut h = digest(DigestId::Sha256, b"negative test message");
        let mut rng = CounterRng(7);
        let sig = sk.sign_prehash(&h, &mut rng).unwrap();
        pk.verify_prehash(&h, &sig).unwrap();

        // Single-bit flip.
        h[0] ^= 0x01;
        assert_eq!(
            pk.verify_prehash(&h, &sig).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        h[0] ^= 0x01;

        // Truncated digest (different `e`).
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
        let d_bytes = hex_bytes("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let msg = b"broken rng must never produce k=1 signature";
        let expected_err = Err(CryptoError::StrError("ecdsa: failed to sample nonce"));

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

            // Boundary: 127 invalid draws followed by a valid draw on attempt 128 succeeds.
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

    /// RFC 6979 A.2.5 — built-in deterministic signing on P-256 with SHA-256
    /// for messages "sample" and "test".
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
            let expect = EcdsaSignature::from_bn(bn_hex(exp_r_hex), bn_hex(exp_s_hex)).unwrap();

            let sig = sk.sign_deterministic(DigestId::Sha256, msg).unwrap();
            assert_eq!(sig, expect, "P-256 deterministic");
            pk.verify(DigestId::Sha256, msg, &sig).unwrap();

            let h = digest(DigestId::Sha256, msg);
            let sig2 = sk.sign_prehash_deterministic(DigestId::Sha256, &h).unwrap();
            assert_eq!(sig2, sig);
            pk.verify_prehash(&h, &expect).unwrap();
        }
    }

    /// RFC 6979 A.2.6 — built-in deterministic signing on P-384 with SHA-384
    /// for messages "sample" and "test".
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
            let expect = EcdsaSignature::from_bn(bn_hex(exp_r_hex), bn_hex(exp_s_hex)).unwrap();

            let sig = sk.sign_deterministic(DigestId::Sha384, msg).unwrap();
            assert_eq!(sig, expect, "P-384 deterministic");
            pk.verify(DigestId::Sha384, msg, &sig).unwrap();

            let h = digest(DigestId::Sha384, msg);
            let sig2 = sk.sign_prehash_deterministic(DigestId::Sha384, &h).unwrap();
            assert_eq!(sig2, sig);
            pk.verify_prehash(&h, &expect).unwrap();
        }
    }

    /// RFC 6979 A.2.7 — built-in deterministic signing on P-521 with SHA-512,
    /// exercising `qlen = 521` / `rlen = 66` and right-shifting `bits2int`.
    #[test]
    fn rfc6979_deterministic_p521_sha512_vector() {
        let sk = sk_hex(
            CurveId::P521,
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C
             AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83
             538",
        );
        let expect = EcdsaSignature::from_bn(
            bn_hex(
                "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1
                 74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E37
                 7FA",
            ),
            bn_hex(
                "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2
                 82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A
                 67A",
            ),
        )
        .unwrap();

        let msg = b"sample";
        let sig = sk.sign_deterministic(DigestId::Sha512, msg).unwrap();
        assert_eq!(sig, expect, "P-521 deterministic");

        let h = digest(DigestId::Sha512, msg);
        let sig2 = sk.sign_prehash_deterministic(DigestId::Sha512, &h).unwrap();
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
        // 128-byte buffer (1024 bits) truncated to leftmost 521 bits must equal
        // Bn::from_be_bytes(&buf) >> (1024 - 521).
        let buf: Vec<u8> = (0..128)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(0x81))
            .collect();
        let got = rfc6979_bits2int(&buf, 521);
        let mut want = Bn::from_be_bytes(&buf);
        for _ in 0..(1024 - 521) {
            want.shr1();
        }
        assert_eq!(got, want);
        assert_eq!(got.bit_len(), 521);

        // Byte-aligned truncation (`excess == 0`) must keep the leftmost `qlen / 8` bytes.
        assert_eq!(
            rfc6979_bits2int(&buf[..64], 256),
            Bn::from_be_bytes(&buf[..32])
        );
        assert_eq!(
            rfc6979_bits2int(&buf[..64], 384),
            Bn::from_be_bytes(&buf[..48])
        );

        // Exact boundary (`blen == qlen`) and short inputs (`blen < qlen`) must not shift.
        assert_eq!(
            rfc6979_bits2int(&buf[..32], 256),
            Bn::from_be_bytes(&buf[..32])
        );
        assert_eq!(
            rfc6979_bits2int(&buf[..64], 521),
            Bn::from_be_bytes(&buf[..64])
        );
    }

    #[test]
    fn rfc6979_cross_hashes_determinism_and_all_digests() {
        let d_bytes = hex_bytes("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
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

        // Exercise all 11 DigestId HMAC dispatches on the same precomputed digest
        // and verify every variant produces a valid, distinct deterministic signature.
        let sk_p256 = EcdsaPrivateKey::from_bytes(CurveId::P256, &d_bytes).unwrap();
        let pk_p256 = sk_p256.public_key();
        let fixed_digest = digest(DigestId::Sha256, msg);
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
        let sigs: Vec<_> = all_digests
            .iter()
            .map(|&did| {
                sk_p256
                    .sign_prehash_deterministic(did, &fixed_digest)
                    .unwrap()
            })
            .collect();
        for i in 0..sigs.len() {
            pk_p256.verify_prehash(&fixed_digest, &sigs[i]).unwrap();
            for j in (i + 1)..sigs.len() {
                assert_ne!(
                    sigs[i], sigs[j],
                    "{:?} and {:?} must not collide",
                    all_digests[i], all_digests[j]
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
        let c = curve(CurveId::P256);
        let pk = sk.public_key();

        // 2^256 - 1 > P256_N: RFC 6979 §2.3.4 bits2octets must reduce bits2int(h1) mod n.
        let digest_ge_n = [0xffu8; 32];
        let reduced_bn = Bn::from_be_bytes(&digest_ge_n).modulus(&c.n);
        let digest_reduced = reduced_bn.to_be_bytes_padded(32).unwrap();
        assert_ne!(digest_ge_n.as_slice(), digest_reduced.as_slice());

        let sig_hi = sk
            .sign_prehash_deterministic(DigestId::Sha256, &digest_ge_n)
            .unwrap();
        let sig_red = sk
            .sign_prehash_deterministic(DigestId::Sha256, &digest_reduced)
            .unwrap();
        assert_eq!(sig_hi, sig_red, "bits2octets must reduce h1 >= n mod n");
        pk.verify_prehash(&digest_ge_n, &sig_hi).unwrap();

        // Overlong 64-byte digest with leftmost 256 bits == 2^256 - 1 (> n) must
        // truncate to 256 bits and reduce identically under SHA-512.
        let digest_overlong = [0xffu8; 64];
        let sig_over = sk
            .sign_prehash_deterministic(DigestId::Sha512, &digest_overlong)
            .unwrap();
        let sig_over_red = sk
            .sign_prehash_deterministic(DigestId::Sha512, &digest_reduced)
            .unwrap();
        assert_eq!(sig_over, sig_over_red);
        pk.verify_prehash(&digest_overlong, &sig_over).unwrap();

        // Empty digest encodes to 0 and matches an all-zero 32-byte digest.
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

            // Component roundtrip.
            let from_comp =
                EcdsaSignature::from_components(&sig.r_bytes(), &sig.s_bytes()).unwrap();
            assert_eq!(from_comp, sig);

            // DER roundtrip.
            let der = sig.to_der();
            assert_eq!(der[0], 0x30);
            let from_der = EcdsaSignature::from_der(&der).unwrap();
            assert_eq!(from_der, sig);
            pk.verify(did, msg, &from_der).unwrap();

            // Fixed-width roundtrip.
            let fixed = sig.to_fixed_bytes(cid).unwrap();
            assert_eq!(fixed.len(), 2 * cid.field_bytes());
            let from_fixed = EcdsaSignature::from_fixed_bytes(cid, &fixed).unwrap();
            assert_eq!(from_fixed, sig);
            pk.verify(did, msg, &from_fixed).unwrap();
        }

        // Small components pad cleanly to fixed width and roundtrip through DER.
        let small = EcdsaSignature::from_components(&[0x01], &[0x80]).unwrap();
        assert_eq!(small.r_bytes(), vec![0x01]);
        assert_eq!(small.s_bytes(), vec![0x80]);
        let small_der = small.to_der();
        assert_eq!(
            small_der,
            vec![0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]
        );
        assert_eq!(EcdsaSignature::from_der(&small_der).unwrap(), small);
        let small_fixed = small.to_fixed_bytes(CurveId::P256).unwrap();
        assert_eq!(small_fixed.len(), 64);
        assert_eq!(small_fixed[31], 0x01);
        assert_eq!(small_fixed[63], 0x80);
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &small_fixed).unwrap(),
            small
        );

        // Component exceeding target curve width must fail `to_fixed_bytes`.
        let wide = EcdsaSignature::from_components(&[0x01; 33], &[0x01]).unwrap();
        assert_eq!(
            wide.to_fixed_bytes(CurveId::P256).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: signature component exceeds curve width")
        );
        assert!(wide.to_fixed_bytes(CurveId::P384).is_ok());
    }

    /// Invalid signatures, malformed DER/fixed encodings, and invalid keys are rejected.
    #[test]
    fn reject_invalid_keys_and_signatures() {
        // Invalid signatures via components / bn / DER / fixed.
        assert_eq!(
            EcdsaSignature::from_components(&[], &[1]).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: empty signature component")
        );
        assert_eq!(
            EcdsaSignature::from_components(&[1], &[]).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: empty signature component")
        );
        assert_eq!(
            EcdsaSignature::from_components(&[0, 0], &[1]).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );
        assert_eq!(
            EcdsaSignature::from_components(&[1], &[0]).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );
        assert_eq!(
            EcdsaSignature::from_bn(Bn::zero(), Bn::one()).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );
        assert_eq!(
            EcdsaSignature::from_bn(Bn::one(), Bn::zero()).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );

        // Malformed / non-canonical / zero-component DER signatures.
        assert_eq!(
            EcdsaSignature::from_der(&[]).unwrap_err(),
            CryptoError::InvalidParameterStr("der: invalid tag")
        );
        // Zero r: SEQUENCE { INTEGER 0, INTEGER 1 }
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01])
                .unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );
        // Zero s: SEQUENCE { INTEGER 1, INTEGER 0 }
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00])
                .unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );
        // Negative integer (MSB set without leading 0x00).
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01])
                .unwrap_err(),
            CryptoError::InvalidParameterStr("der: invalid unsigned integer")
        );
        // Non-canonical leading zero.
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01])
                .unwrap_err(),
            CryptoError::InvalidParameterStr("der: non-canonical integer")
        );
        // Trailing byte after SEQUENCE.
        assert_eq!(
            EcdsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00])
                .unwrap_err(),
            CryptoError::InvalidParameterStr("der: trailing bytes")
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
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );
        let mut zero_s = [0u8; 64];
        zero_s[31] = 1;
        assert_eq!(
            EcdsaSignature::from_fixed_bytes(CurveId::P256, &zero_s).unwrap_err(),
            CryptoError::InvalidParameterStr("ecdsa: zero signature component")
        );

        // Invalid private & public keys on every curve, plus out-of-range sig verification.
        for cid in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let c = curve(cid);
            let width = cid.field_bytes();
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
            let mut overlong = vec![0u8; width + 1];
            overlong[width] = 1;
            assert_eq!(
                EcdsaPrivateKey::from_bytes(cid, &overlong).unwrap_err(),
                CryptoError::InvalidKeySize {
                    expected: expected_key_size,
                    actual: width + 1,
                }
            );
            assert_eq!(
                EcdsaPrivateKey::from_bytes(cid, &vec![0u8; width]).unwrap_err(),
                CryptoError::StrError("ecdsa: private key out of range")
            );
            assert_eq!(
                EcdsaPrivateKey::from_bytes(cid, &c.n.to_be_bytes_padded(width).unwrap())
                    .unwrap_err(),
                CryptoError::StrError("ecdsa: private key out of range")
            );
            assert_eq!(
                EcdsaPrivateKey::from_bn(cid, Bn::zero()).unwrap_err(),
                CryptoError::StrError("ecdsa: private key out of range")
            );
            assert_eq!(
                EcdsaPrivateKey::from_bn(cid, c.n.clone()).unwrap_err(),
                CryptoError::StrError("ecdsa: private key out of range")
            );
            assert_eq!(
                EcdsaPrivateKey::from_bn(cid, c.n.add(&Bn::one())).unwrap_err(),
                CryptoError::StrError("ecdsa: private key out of range")
            );
            assert_eq!(
                EcdsaPrivateKey::from_bn(cid, c.n.add(&c.n)).unwrap_err(),
                CryptoError::StrError("ecdsa: private key out of range")
            );
            assert_eq!(
                EcdsaPrivateKey::generate(cid, &mut ConstRng(0x00)).unwrap_err(),
                CryptoError::StrError("ecdsa: failed to sample private key")
            );
            assert_eq!(
                EcdsaPrivateKey::generate(cid, &mut ConstRng(0xff)).unwrap_err(),
                CryptoError::StrError("ecdsa: failed to sample private key")
            );

            // Public key validation: empty, infinity, invalid prefixes, off-curve, non-canonical.
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &[]).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: empty point encoding")
            );
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &[0x00]).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: bad point encoding")
            );
            for bad_prefix in [0x01u8, 0x05u8, 0x06u8] {
                let mut bad = vec![bad_prefix; 1 + width];
                bad[1..].copy_from_slice(&crate::internal::ec::coord_padded(&c.gx, width));
                assert_eq!(
                    EcdsaPublicKey::from_sec1_bytes(cid, &bad).unwrap_err(),
                    CryptoError::InvalidParameterStr("ec: bad point encoding")
                );
            }

            let off_curve = Point {
                x: c.gx.clone(),
                y: c.gy.add(&Bn::one()).modulus(&c.p),
                infinity: false,
            };
            let mut sec1_off = vec![0u8; 1 + 2 * width];
            sec1_off[0] = 0x04;
            write_bn_be_padded(&off_curve.x, &mut sec1_off[1..1 + width]);
            write_bn_be_padded(&off_curve.y, &mut sec1_off[1 + width..]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &sec1_off).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: point not on curve")
            );

            // True non-canonical SEC1 encoding: lift an on-curve point (x, y) to (x + p, y).
            let mut exp = c.p.add(&Bn::one());
            exp.shr1();
            exp.shr1();
            let (x_small, y_valid) = (1u64..128)
                .find_map(|xv| {
                    let x = Bn::from_u64(xv);
                    let rhs = x
                        .modmul(&x, &c.p)
                        .modmul(&x, &c.p)
                        .add(&c.a.modmul(&x, &c.p))
                        .add(&c.b)
                        .modulus(&c.p);
                    let y = rhs.mod_pow(&exp, &c.p).ok()?;
                    (y.modmul(&y, &c.p) == rhs).then_some((x, y))
                })
                .expect("NIST curve has a small-x point");

            let mut sec1_canon = vec![0u8; 1 + 2 * width];
            sec1_canon[0] = 0x04;
            write_bn_be_padded(&x_small, &mut sec1_canon[1..1 + width]);
            write_bn_be_padded(&y_valid, &mut sec1_canon[1 + width..]);
            assert!(EcdsaPublicKey::from_sec1_bytes(cid, &sec1_canon).is_ok());

            let x_plus_p = x_small.add(&c.p);
            assert!(x_plus_p.byte_len() <= width);
            let lifted = Point {
                x: x_plus_p.clone(),
                y: y_valid.clone(),
                infinity: false,
            };
            assert!(lifted.is_on_curve(&c));

            let mut sec1_non_canon = vec![0u8; 1 + 2 * width];
            sec1_non_canon[0] = 0x04;
            write_bn_be_padded(&x_plus_p, &mut sec1_non_canon[1..1 + width]);
            write_bn_be_padded(&y_valid, &mut sec1_non_canon[1 + width..]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &sec1_non_canon).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: non-canonical point coordinate")
            );

            assert_eq!(
                EcdsaPublicKey::from_point(cid, Point::infinity()).unwrap_err(),
                CryptoError::InvalidParameterStr("ecdsa: point at infinity")
            );
            assert_eq!(
                EcdsaPublicKey::from_point(
                    cid,
                    Point {
                        x: c.gx.add(&c.p),
                        y: c.gy.clone(),
                        infinity: false,
                    }
                )
                .unwrap_err(),
                CryptoError::InvalidParameterStr("ecdsa: non-canonical point coordinate")
            );
            assert_eq!(
                EcdsaPublicKey::from_point(cid, off_curve).unwrap_err(),
                CryptoError::InvalidParameterStr("ecdsa: point not on curve")
            );

            // Verification must reject r >= n and s >= n with AuthenticationFailed.
            let pk = EcdsaPrivateKey::from_bytes(cid, &[1]).unwrap().public_key();
            let sig_r_ge_n = EcdsaSignature::from_bn(c.n.clone(), Bn::one()).unwrap();
            let sig_s_ge_n = EcdsaSignature::from_bn(Bn::one(), c.n.clone()).unwrap();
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
        assert_eq!(format!("{sk1:?}"), "EcdsaPrivateKey { curve: P256, .. }");
        assert_eq!(format!("{pk1:?}"), "EcdsaPublicKey { curve: P256, .. }");

        sk1.zeroize_secrets();
        assert!(sk1.scalar.is_zero());
        assert!(sk1.scalar.limbs.is_empty());
    }

    /// Compressed SEC1 decoding across P-256, P-384, and P-521:
    /// valid 0x02/0x03 round-trip matching uncompressed key, flipped parity
    /// gives -P whose verify fails, non-canonical x >= p rejected, quadratic
    /// non-residue rejected, and wrong lengths rejected.
    #[test]
    fn compressed_sec1_decoding_roundtrip_and_rejection() {
        let msg = b"compressed sec1 verification test";

        for (cid, did) in [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ] {
            let c = curve(cid);
            let width = cid.field_bytes();

            // Exercise both even (0x02) and odd (0x03) y-parities on every curve.
            let mut saw_even = false;
            let mut saw_odd = false;
            for d_val in 1u64..=16 {
                let sk = EcdsaPrivateKey::from_bytes(cid, &d_val.to_be_bytes()).unwrap();
                let pk = sk.public_key();
                let uncomp = pk.to_sec1_bytes();
                let y_is_odd = (uncomp[uncomp.len() - 1] & 1) == 1;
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

                let mut comp = vec![0u8; 1 + width];
                comp[0] = good_tag;
                comp[1..].copy_from_slice(&uncomp[1..1 + width]);

                let pk_from_comp = EcdsaPublicKey::from_sec1_bytes(cid, &comp).unwrap();
                assert_eq!(pk_from_comp, pk, "{cid:?}: compressed decode mismatch");
                assert_eq!(pk_from_comp.to_sec1_bytes(), uncomp);

                let sig = sk.sign_deterministic(did, msg).unwrap();
                assert_eq!(pk_from_comp.verify(did, msg, &sig), Ok(()));

                // Flipping parity (0x02 <-> 0x03) yields -P = (x, p - y),
                // which is on the curve but MUST fail signature verification.
                let mut flipped = comp.clone();
                flipped[0] = bad_tag;
                let neg_pk = EcdsaPublicKey::from_sec1_bytes(cid, &flipped).unwrap();
                assert_ne!(neg_pk, pk);
                assert_eq!(neg_pk.point.x, pk.point.x);
                assert_eq!(neg_pk.point.y, c.p.sub(&pk.point.y).unwrap());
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

            // Non-canonical x == p and x == x_small + p (fits in `width` bytes).
            let mut x_eq_p = vec![0x02u8; 1 + width];
            write_bn_be_padded(&c.p, &mut x_eq_p[1..]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &x_eq_p).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: non-canonical point coordinate")
            );
            let x_gt_p = c.p.add(&Bn::one());
            assert!(x_gt_p.byte_len() <= width);
            let mut x_over_p = vec![0x03u8; 1 + width];
            write_bn_be_padded(&x_gt_p, &mut x_over_p[1..]);
            assert_eq!(
                EcdsaPublicKey::from_sec1_bytes(cid, &x_over_p).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: non-canonical point coordinate")
            );

            // Quadratic non-residue x (x^3 + a*x + b has no square root mod p).
            let mut exp = c.p.add(&Bn::one());
            exp.shr1();
            exp.shr1();
            let non_residue_x = (1u64..128)
                .find_map(|xv| {
                    let x = Bn::from_u64(xv);
                    let rhs = x
                        .modmul(&x, &c.p)
                        .modmul(&x, &c.p)
                        .add(&c.a.modmul(&x, &c.p))
                        .add(&c.b)
                        .modulus(&c.p);
                    let y = rhs.mod_pow(&exp, &c.p).ok()?;
                    (y.modmul(&y, &c.p) != rhs).then_some(x)
                })
                .expect("NIST curve has a small-x quadratic non-residue");

            for tag in [0x02u8, 0x03u8] {
                let mut non_res = vec![tag; 1 + width];
                write_bn_be_padded(&non_residue_x, &mut non_res[1..]);
                assert_eq!(
                    EcdsaPublicKey::from_sec1_bytes(cid, &non_res).unwrap_err(),
                    CryptoError::InvalidParameterStr("ec: point not on curve")
                );
            }

            // Wrong lengths for compressed points.
            for tag in [0x02u8, 0x03u8] {
                for bad_len in [1usize, width, 2 + width, 1 + 2 * width] {
                    let mut bad = vec![0u8; bad_len];
                    bad[0] = tag;
                    assert_eq!(
                        EcdsaPublicKey::from_sec1_bytes(cid, &bad).unwrap_err(),
                        CryptoError::InvalidParameterStr("ec: bad point encoding")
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
