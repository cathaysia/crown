//! Elliptic Curve Diffie-Hellman (NIST SP 800-56A style).
//!
//! Shared secret is the big-endian X coordinate of `d * peer`, left-padded
//! to the curve field size (RFC 5903 §7): 32 bytes for P-256, 48 for P-384,
//! 66 for P-521, returned in a stack-allocated [`EcdhSharedSecret`].
//!
//! All core operations run on the stack with zero heap allocations (`no_std`
//! without `alloc`).

use crate::error::{CryptoError, CryptoResult};
use crate::internal::ec::field::{self, AffinePoint, Limbs, MAX_FIELD_BYTES};
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;

pub use crate::internal::ec::CurveId;

#[cfg(feature = "alloc")]
use crate::internal::bn::Bn;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Stack-allocated ECDH shared secret (big-endian X coordinate, left-padded
/// to the curve field width: 32, 48, or 66 bytes).
///
/// Redacts its contents in [`core::fmt::Debug`], compares in constant time,
/// and zeroizes its buffer on [`Drop`].
pub struct EcdhSharedSecret {
    buf: [u8; MAX_FIELD_BYTES],
    len: u8,
}

impl EcdhSharedSecret {
    fn zeroize_secrets(&mut self) {
        self.buf.zeroize();
        self.len.zeroize();
    }

    /// Borrow the shared secret bytes (32, 48, or 66 bytes).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    /// Borrow the shared secret as a byte slice (alias for [`Self::as_bytes`]).
    pub fn as_slice(&self) -> &[u8] {
        self.as_bytes()
    }

    /// Byte length of the shared secret (32 for P-256, 48 for P-384, 66 for P-521).
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if the shared secret has zero length.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl AsRef<[u8]> for EcdhSharedSecret {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl core::fmt::Debug for EcdhSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdhSharedSecret")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Drop for EcdhSharedSecret {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for EcdhSharedSecret {}

impl PartialEq for EcdhSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && constant_time_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for EcdhSharedSecret {}

/// Validated ECDH public key bound to a [`CurveId`].
#[derive(Clone, PartialEq, Eq)]
pub struct EcdhPublicKey {
    curve: CurveId,
    point: AffinePoint,
}

impl core::hash::Hash for EcdhPublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.curve.hash(state);
        self.point.x.hash(state);
        self.point.y.hash(state);
        self.point.infinity.hash(state);
    }
}

impl core::fmt::Debug for EcdhPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdhPublicKey")
            .field("curve", &self.curve)
            .finish_non_exhaustive()
    }
}

impl EcdhPublicKey {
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

    #[cfg(test)]
    pub(crate) fn affine_point(&self) -> &AffinePoint {
        &self.point
    }
}

/// Validated ECDH private key bound to a [`CurveId`] (`1 <= scalar < n`).
///
/// Redacts the secret scalar in [`core::fmt::Debug`], compares in constant time,
/// and zeroizes the scalar on [`Drop`].
#[derive(Clone)]
pub struct EcdhPrivateKey {
    curve: CurveId,
    d: Limbs,
}

impl core::fmt::Debug for EcdhPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdhPrivateKey")
            .field("curve", &self.curve)
            .finish_non_exhaustive()
    }
}

impl Drop for EcdhPrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for EcdhPrivateKey {}

impl PartialEq for EcdhPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        if self.curve != other.curve {
            return false;
        }
        let s = field::curve_for(self.curve).scalar.limbs;
        bool::from(field::limbs_eq(&self.d, &other.d, s))
    }
}

impl Eq for EcdhPrivateKey {}

impl EcdhPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.d.zeroize();
    }

    /// Generate a fresh private key on `curve_id` using `rng`.
    pub fn generate(curve_id: CurveId, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let c = field::curve_for(curve_id);
        // Sample a private scalar in [1, n-1]. Clear the unused high bits so a
        // draw lies in [0, 2^bitlen(n)) and rejection rate stays negligible
        // (matters for P-521, where field bytes are wider than the order).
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

    /// Derive the corresponding [`EcdhPublicKey`] (`d * G`).
    #[must_use]
    pub fn public_key(&self) -> EcdhPublicKey {
        let c = field::curve_for(self.curve);
        let point = field::scalar_mul_base(c, &self.d);
        EcdhPublicKey {
            curve: self.curve,
            point,
        }
    }

    /// Compute the ECDH shared secret with `peer`.
    ///
    /// Rejects cross-curve peers with `CryptoError::InvalidKey(crate::error::KeyError::Mismatch)`
    /// and scrubs intermediate shared point coordinates before returning.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] on a curve mismatch, an out-of-range
    /// private scalar, or an invalid peer point (including the point at infinity).
    #[must_use = "result must be used"]
    pub fn diffie_hellman(&self, peer: &EcdhPublicKey) -> CryptoResult<EcdhSharedSecret> {
        if self.curve != peer.curve {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::Mismatch));
        }
        let c = field::curve_for(self.curve);
        if !bool::from(field::limbs_in_range_1_to(
            &self.d,
            &c.scalar.m,
            c.scalar.limbs,
        )) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        if peer.point.is_infinity() {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidPoint,
            ));
        }
        let mut shared = field::scalar_mul(c, &peer.point, &self.d);
        if shared.is_infinity() {
            shared.zeroize();
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::IdentityPoint,
            ));
        }
        let width = self.curve.field_bytes();
        let mut buf = [0u8; MAX_FIELD_BYTES];
        field::to_be_bytes_padded(&shared.x, &mut buf[..width]);
        shared.zeroize();
        Ok(EcdhSharedSecret {
            buf,
            len: width as u8,
        })
    }
}

/// Single-use ECDH ephemeral secret.
///
/// [`Self::diffie_hellman`] consumes `self`. The type is not [`Clone`].
/// The scalar is zeroized on [`Drop`].
pub struct EcdhEphemeralSecret {
    inner: EcdhPrivateKey,
}

impl EcdhEphemeralSecret {
    /// Generate a fresh ephemeral secret on `curve` from `rng`.
    pub fn generate(curve: CurveId, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        Ok(Self {
            inner: EcdhPrivateKey::generate(curve, rng)?,
        })
    }

    /// Curve this secret was generated on.
    #[must_use]
    pub const fn curve(&self) -> CurveId {
        self.inner.curve()
    }

    /// Derive the corresponding public key without consuming the secret.
    #[must_use]
    pub fn public_key(&self) -> EcdhPublicKey {
        self.inner.public_key()
    }

    /// Compute the shared secret with `peer`, consuming this ephemeral secret.
    ///
    /// # Errors
    ///
    /// Returns an error on a curve mismatch or an invalid peer point.
    #[must_use = "result must be used"]
    pub fn diffie_hellman(self, peer: &EcdhPublicKey) -> CryptoResult<EcdhSharedSecret> {
        self.inner.diffie_hellman(peer)
    }
}

impl core::fmt::Debug for EcdhEphemeralSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdhEphemeralSecret")
            .field("curve", &self.inner.curve())
            .finish_non_exhaustive()
    }
}

impl Drop for EcdhEphemeralSecret {
    fn drop(&mut self) {
        self.inner.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for EcdhEphemeralSecret {}

#[cfg(test)]
mod tests {
    use super::*;

    struct IncRng(u64);
    impl CryptoRng for IncRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn ephemeral_agrees_with_static_key() {
        let mut rng_a = IncRng(1);
        let mut rng_b = IncRng(2);
        let a = EcdhEphemeralSecret::generate(CurveId::P256, &mut rng_a).unwrap();
        let b = EcdhPrivateKey::generate(CurveId::P256, &mut rng_b).unwrap();
        assert_eq!(a.curve(), CurveId::P256);
        let a_pub = a.public_key();
        let b_pub = b.public_key();
        let ss_a = a.diffie_hellman(&b_pub).unwrap();
        let ss_b = b.diffie_hellman(&a_pub).unwrap();
        assert_eq!(ss_a.as_bytes(), ss_b.as_bytes());
    }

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
        let mut buf = [0u8; MAX_FIELD_BYTES];
        let n = decode_hex_stack(s, &mut buf);
        field::from_be_bytes(&buf[..n], MAX_FIELD_BYTES)
    }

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

    /// RFC 5903 §8.1 — 256-bit Random ECP Group.
    /// Shared secret is `girx`.
    #[test]
    fn rfc5903_p256() {
        let mut b1 = [0u8; 32];
        let mut b2 = [0u8; 32];
        let mut shared_girx = [0u8; 32];
        decode_hex_stack(
            "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
            &mut b1,
        );
        decode_hex_stack(
            "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53",
            &mut b2,
        );
        decode_hex_stack(
            "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE",
            &mut shared_girx,
        );

        let sk_i = EcdhPrivateKey::from_bytes(CurveId::P256, &b1).unwrap();
        let sk_r = EcdhPrivateKey::from_bytes(CurveId::P256, &b2).unwrap();

        let gix = limbs_hex("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180");
        let giy = limbs_hex("5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3");
        let grx = limbs_hex("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63");
        let gry = limbs_hex("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");

        let pub_i = sk_i.public_key();
        let pub_r = sk_r.public_key();
        assert_eq!(pub_i.affine_point().x, gix);
        assert_eq!(pub_i.affine_point().y, giy);
        assert_eq!(pub_r.affine_point().x, grx);
        assert_eq!(pub_r.affine_point().y, gry);

        // Zero-alloc stack SEC1 roundtrip on both public keys.
        let mut sec1_i = [0u8; 65];
        let mut sec1_r = [0u8; 65];
        assert_eq!(pub_i.to_sec1_into(&mut sec1_i).unwrap(), 65);
        assert_eq!(pub_r.to_sec1_into(&mut sec1_r).unwrap(), 65);
        let pub_i_rt = EcdhPublicKey::from_sec1_bytes(CurveId::P256, &sec1_i).unwrap();
        let pub_r_rt = EcdhPublicKey::from_sec1_bytes(CurveId::P256, &sec1_r).unwrap();
        assert_eq!(pub_i_rt, pub_i);
        assert_eq!(pub_r_rt, pub_r);

        let s1 = sk_i.diffie_hellman(&pub_r).unwrap();
        let s2 = sk_r.diffie_hellman(&pub_i).unwrap();
        assert_eq!(s1, s2, "both sides must agree");
        assert_eq!(s1.len(), 32);
        assert!(!s1.is_empty());
        assert_eq!(s1.as_bytes(), &shared_girx[..], "RFC 5903 girx");
    }

    /// RFC 5903 §8.2 — 384-bit Random ECP Group.
    #[test]
    fn rfc5903_p384() {
        let mut b1 = [0u8; 48];
        let mut b2 = [0u8; 48];
        let mut shared_girx = [0u8; 48];
        decode_hex_stack(
            "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655
             E35B538041E649EE3FAEF896783AB194",
            &mut b1,
        );
        decode_hex_stack(
            "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942
             E0308312916B8ED2960E4BD55A7448FC",
            &mut b2,
        );
        decode_hex_stack(
            "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4
             D603135569B9E9D09CF5D4A270F59746",
            &mut shared_girx,
        );

        let sk_i = EcdhPrivateKey::from_bytes(CurveId::P384, &b1).unwrap();
        let sk_r = EcdhPrivateKey::from_bytes(CurveId::P384, &b2).unwrap();

        let gix = limbs_hex(
            "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6
             DE3AC808ACB4BDB4C88732AEE95F41AA",
        );
        let giy = limbs_hex(
            "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38E
             EB9FCFF3C2C947DAE69B4C634573A81C",
        );
        let grx = limbs_hex(
            "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D
             0D1AC43A0336DEF96FDA41D0774A3571",
        );
        let gry = limbs_hex(
            "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FF
             F83FA40142209DFF5EAAD96DB9E6386C",
        );

        let pub_i = sk_i.public_key();
        let pub_r = sk_r.public_key();
        assert_eq!(pub_i.affine_point().x, gix);
        assert_eq!(pub_i.affine_point().y, giy);
        assert_eq!(pub_r.affine_point().x, grx);
        assert_eq!(pub_r.affine_point().y, gry);

        let s1 = sk_i.diffie_hellman(&pub_r).unwrap();
        let s2 = sk_r.diffie_hellman(&pub_i).unwrap();
        assert_eq!(s1, s2, "both sides must agree");
        assert_eq!(s1.len(), 48);
        assert_eq!(s1.as_bytes(), &shared_girx[..], "RFC 5903 P-384 girx");
    }

    /// RFC 5903 §8.3 — 521-bit Random ECP Group.
    #[test]
    fn rfc5903_p521() {
        let mut b1 = [0u8; 66];
        let mut b2 = [0u8; 66];
        let mut shared_girx = [0u8; 66];
        decode_hex_stack(
            "0037ADE9319A89F4DABDB3EF411AACCCA5123C61ACAB57B5393DCE47608172A0
             95AA85A30FE1C2952C6771D937BA9777F5957B2639BAB072462F68C27A57382D
             4A52",
            &mut b1,
        );
        decode_hex_stack(
            "0145BA99A847AF43793FDD0E872E7CDFA16BE30FDC780F97BCCC3F078380201E
             9C677D600B343757A3BDBF2A3163E4C2F869CCA7458AA4A4EFFC311F5CB15168
             5EB9",
            &mut b2,
        );
        decode_hex_stack(
            "01144C7D79AE6956BC8EDB8E7C787C4521CB086FA64407F97894E5E6B2D79B04
             D1427E73CA4BAA240A34786859810C06B3C715A3A8CC3151F2BEE417996D19F3
             DDEA",
            &mut shared_girx,
        );

        let sk_i = EcdhPrivateKey::from_bytes(CurveId::P521, &b1).unwrap();
        let sk_r = EcdhPrivateKey::from_bytes(CurveId::P521, &b2).unwrap();

        let pub_i = sk_i.public_key();
        let pub_r = sk_r.public_key();
        let mut sec1 = [0u8; 133];
        assert_eq!(pub_i.to_sec1_into(&mut sec1).unwrap(), 133);
        assert_eq!(pub_r.to_sec1_into(&mut sec1).unwrap(), 133);

        let s1 = sk_i.diffie_hellman(&pub_r).unwrap();
        let s2 = sk_r.diffie_hellman(&pub_i).unwrap();
        assert_eq!(s1, s2, "both sides must agree");
        assert_eq!(s1.len(), 66);
        assert_eq!(s1.as_bytes(), &shared_girx[..], "RFC 5903 P-521 girx");
    }

    /// Key generation, serialization, and key agreement roundtrip across all curves.
    #[test]
    fn generate_roundtrip() {
        let mut rng = CounterRng(0x1234_5678_9abc_def0);
        for id in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let width = id.field_bytes();
            let sk1 = EcdhPrivateKey::generate(id, &mut rng).unwrap();
            let sk2 = EcdhPrivateKey::generate(id, &mut rng).unwrap();
            assert_eq!(sk1.curve(), id);
            assert_eq!(sk2.curve(), id);

            let mut sk1_buf = [0u8; MAX_FIELD_BYTES];
            assert_eq!(
                sk1.to_bytes_into(&mut sk1_buf[..width - 1]).unwrap_err(),
                CryptoError::BufferTooSmall
            );
            assert_eq!(sk1.to_bytes_into(&mut sk1_buf[..width]).unwrap(), width);
            let sk1_rt = EcdhPrivateKey::from_bytes(id, &sk1_buf[..width]).unwrap();
            assert_eq!(sk1_rt, sk1);

            let pk1 = sk1.public_key();
            let pk2 = sk2.public_key();
            assert_eq!(pk1.curve(), id);
            let sec1_len = 1 + 2 * width;
            let mut pk1_sec1 = [0u8; 1 + 2 * MAX_FIELD_BYTES];
            assert_eq!(
                pk1.to_sec1_into(&mut pk1_sec1[..sec1_len - 1]).unwrap_err(),
                CryptoError::BufferTooSmall
            );
            assert_eq!(
                pk1.to_sec1_into(&mut pk1_sec1[..sec1_len]).unwrap(),
                sec1_len
            );
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &pk1_sec1[..sec1_len]).unwrap(),
                pk1
            );

            #[cfg(feature = "alloc")]
            {
                assert_eq!(&*sk1.to_bytes(), &sk1_buf[..width]);
                assert_eq!(pk1.to_sec1_bytes().as_slice(), &pk1_sec1[..sec1_len]);
            }

            let s12 = sk1.diffie_hellman(&pk2).unwrap();
            let s21 = sk2.diffie_hellman(&pk1).unwrap();
            assert_eq!(s12, s21);
            assert_eq!(s12.len(), width);
        }
    }

    /// Cross-curve key agreement is rejected immediately.
    #[test]
    fn cross_curve_mismatch_rejected() {
        let mut rng = CounterRng(0x55aa_55aa_1234_5678);
        let curves = [CurveId::P256, CurveId::P384, CurveId::P521];
        let sks = [
            EcdhPrivateKey::generate(curves[0], &mut rng).unwrap(),
            EcdhPrivateKey::generate(curves[1], &mut rng).unwrap(),
            EcdhPrivateKey::generate(curves[2], &mut rng).unwrap(),
        ];
        let pks = [
            sks[0].public_key(),
            sks[1].public_key(),
            sks[2].public_key(),
        ];

        for i in 0..3 {
            for j in 0..3 {
                if i == j {
                    continue;
                }
                assert_eq!(
                    sks[i].diffie_hellman(&pks[j]).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::Mismatch)
                );
            }
        }
    }

    /// Invalid private scalars and invalid public points are rejected.
    #[test]
    fn reject_invalid_scalars_and_points() {
        for id in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let c = field::curve_for(id);
            let width = id.field_bytes();
            let expected_key_size = match id {
                CurveId::P256 => "1..=32",
                CurveId::P384 => "1..=48",
                CurveId::P521 => "1..=66",
            };

            // Private key validation: empty, overlong, zero, >= n, broken RNG.
            assert_eq!(
                EcdhPrivateKey::from_bytes(id, &[]).unwrap_err(),
                CryptoError::InvalidKeySize {
                    expected: expected_key_size,
                    actual: 0,
                }
            );
            let mut overlong = [0u8; MAX_FIELD_BYTES + 1];
            overlong[width] = 1;
            assert_eq!(
                EcdhPrivateKey::from_bytes(id, &overlong[..width + 1]).unwrap_err(),
                CryptoError::InvalidKeySize {
                    expected: expected_key_size,
                    actual: width + 1,
                }
            );
            let zeros = [0u8; MAX_FIELD_BYTES];
            assert_eq!(
                EcdhPrivateKey::from_bytes(id, &zeros[..width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
            let mut n_bytes = [0u8; MAX_FIELD_BYTES];
            field::to_be_bytes_padded(&c.scalar.m, &mut n_bytes[..width]);
            assert_eq!(
                EcdhPrivateKey::from_bytes(id, &n_bytes[..width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );

            #[cfg(feature = "alloc")]
            {
                let bn_c = crate::internal::ec::curve(id);
                assert_eq!(
                    EcdhPrivateKey::from_bn(id, Bn::zero()).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
                assert_eq!(
                    EcdhPrivateKey::from_bn(id, bn_c.n.clone()).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
                assert_eq!(
                    EcdhPrivateKey::from_bn(id, bn_c.n.add(&Bn::one())).unwrap_err(),
                    CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
                );
            }

            assert_eq!(
                EcdhPrivateKey::generate(id, &mut ConstRng(0x00)).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar)
            );
            assert_eq!(
                EcdhPrivateKey::generate(id, &mut ConstRng(0xff)).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar)
            );

            // Minimal scalar `1` is valid and pads to `field_bytes()`.
            let sk_one = EcdhPrivateKey::from_bytes(id, &[1]).unwrap();
            let mut padded_one = [0u8; MAX_FIELD_BYTES];
            assert_eq!(
                sk_one.to_bytes_into(&mut padded_one[..width]).unwrap(),
                width
            );
            assert!(padded_one[..width - 1].iter().all(|&b| b == 0));
            assert_eq!(padded_one[width - 1], 1);

            // Public key validation: empty, infinity, compressed (valid & malformed), wrong len, off-curve, >= p.
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &[]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
            );
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &[0x00]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
            );
            // Compressed SEC1 encoding of G (even/odd parity) must decode to ±G.
            let g_parity = if bool::from(field::limbs_is_odd(&c.gy)) {
                0x03u8
            } else {
                0x02u8
            };
            let neg_g_parity = g_parity ^ 0x01;
            let mut compressed_g = [0u8; 1 + MAX_FIELD_BYTES];
            compressed_g[0] = g_parity;
            field::to_be_bytes_padded(&c.gx, &mut compressed_g[1..1 + width]);
            let decoded_g = EcdhPublicKey::from_sec1_bytes(id, &compressed_g[..1 + width]).unwrap();
            assert_eq!(decoded_g.affine_point().x, c.gx);
            assert_eq!(decoded_g.affine_point().y, c.gy);

            // Truncated compressed point and unknown prefix must fail.
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &compressed_g[..width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
            );
            compressed_g[0] = 0x05;
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &compressed_g[..1 + width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::InvalidEncoding)
            );
            // Opposite parity yields -G = (gx, p - gy), and ECDH agrees with uncompressed.
            compressed_g[0] = neg_g_parity;
            let decoded_neg_g =
                EcdhPublicKey::from_sec1_bytes(id, &compressed_g[..1 + width]).unwrap();
            assert_eq!(decoded_neg_g.affine_point().x, c.gx);
            assert_eq!(
                decoded_neg_g.affine_point().y,
                field::mod_neg(&c.gy, &c.field.m, c.field.limbs)
            );
            let sk_test = EcdhPrivateKey::from_bytes(id, &[7]).unwrap();
            let ss_comp = sk_test.diffie_hellman(&decoded_g).unwrap();
            let ss_neg = sk_test.diffie_hellman(&decoded_neg_g).unwrap();
            assert_eq!(ss_comp.as_slice(), ss_comp.as_bytes());
            assert_eq!(ss_comp, ss_neg);

            // Non-canonical compressed coordinate x == p must fail.
            let mut compressed_non_canon = [0u8; 1 + MAX_FIELD_BYTES];
            compressed_non_canon[0] = 0x02;
            field::to_be_bytes_padded(&c.field.m, &mut compressed_non_canon[1..1 + width]);
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &compressed_non_canon[..1 + width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
            assert_eq!(
                EcdhPublicKey::from_affine(id, AffinePoint::infinity()).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::IdentityPoint)
            );

            // Non-canonical coordinate x == p rejected by from_affine.
            assert_eq!(
                EcdhPublicKey::from_affine(
                    id,
                    AffinePoint {
                        x: c.field.m,
                        y: c.gy,
                        infinity: false,
                    }
                )
                .unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );

            // True non-canonical SEC1 encoding: find a small-x on-curve point (x, y)
            // so (x + p, y) fits in `width` bytes and is congruent to (x, y) mod p.
            let s = c.field.limbs;
            let p = &c.field.m;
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
            assert!(EcdhPublicKey::from_sec1_bytes(id, &sec1_canon[..1 + 2 * width]).is_ok());

            // Compute x_plus_p = x_small + p (fits in `width` bytes for all NIST curves).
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
                EcdhPublicKey::from_sec1_bytes(id, &sec1_non_canon[..1 + 2 * width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );

            // Off-curve point with canonical coordinates.
            let off_curve = AffinePoint {
                x: c.gx,
                y: field::mod_add(&c.gy, &field::limbs_one(), p, s),
                infinity: false,
            };
            assert_eq!(
                EcdhPublicKey::from_affine(id, off_curve).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::PointNotOnCurve)
            );
            let mut sec1_off = [0u8; 1 + 2 * MAX_FIELD_BYTES];
            sec1_off[0] = 0x04;
            field::to_be_bytes_padded(&off_curve.x, &mut sec1_off[1..1 + width]);
            field::to_be_bytes_padded(&off_curve.y, &mut sec1_off[1 + width..1 + 2 * width]);
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &sec1_off[..1 + 2 * width]).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::PointNotOnCurve)
            );
        }
    }

    /// Debug formatting redacts private/shared secrets, equality is constant-time,
    /// and zeroization clears internal secret buffers.
    #[test]
    fn zeroize_and_debug_redaction() {
        assert!(core::mem::needs_drop::<EcdhPrivateKey>());
        assert!(core::mem::needs_drop::<EcdhSharedSecret>());
        let mut b1 = [0u8; 32];
        let mut b2 = [0u8; 32];
        decode_hex_stack(
            "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
            &mut b1,
        );
        decode_hex_stack(
            "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53",
            &mut b2,
        );
        let mut sk1 = EcdhPrivateKey::from_bytes(CurveId::P256, &b1).unwrap();
        let sk2 = EcdhPrivateKey::from_bytes(CurveId::P256, &b2).unwrap();
        let sk_p384 = EcdhPrivateKey::from_bytes(CurveId::P384, &[1]).unwrap();

        assert_eq!(sk1, sk1.clone());
        assert_ne!(sk1, sk2);
        assert_ne!(sk1, sk_p384);

        let pk1 = sk1.public_key();
        let pk2 = sk2.public_key();
        let mut shared = sk1.diffie_hellman(&pk2).unwrap();
        let shared2 = sk2.diffie_hellman(&pk1).unwrap();
        assert_eq!(shared, shared2);

        #[cfg(feature = "alloc")]
        {
            assert_eq!(
                alloc::format!("{sk1:?}"),
                "EcdhPrivateKey { curve: P256, .. }"
            );
            assert_eq!(
                alloc::format!("{pk1:?}"),
                "EcdhPublicKey { curve: P256, .. }"
            );
            assert_eq!(
                alloc::format!("{shared:?}"),
                "EcdhSharedSecret { len: 32, .. }"
            );
        }

        sk1.zeroize_secrets();
        assert_eq!(sk1.d, field::limbs_zero());

        shared.zeroize_secrets();
        assert_eq!(shared.buf, [0u8; MAX_FIELD_BYTES]);
        assert_eq!(shared.len, 0);
        assert!(shared.is_empty());
        assert!(shared.as_bytes().is_empty());
    }
}
