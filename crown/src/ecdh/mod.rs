#![forbid(unsafe_code)]
//! Elliptic Curve Diffie-Hellman (NIST SP 800-56A style).
//!
//! Shared secret is the big-endian X coordinate of `d * peer`, left-padded
//! to the curve field size (RFC 5903 §7): 32 bytes for P-256, 48 for P-384,
//! 66 for P-521, returned in a stack-allocated [`EcdhSharedSecret`].

use crate::error::{CryptoError, CryptoResult};
use crate::internal::bn::Bn;
use crate::internal::ec::{curve, decode_strict_uncompressed, mul_base, Point};
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;

pub use crate::internal::ec::CurveId;

use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Maximum coordinate / scalar width in bytes across supported curves (P-521).
const MAX_FIELD_BYTES: usize = 66;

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
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    /// Byte length of the shared secret (32 for P-256, 48 for P-384, 66 for P-521).
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if the shared secret has zero length.
    pub fn is_empty(&self) -> bool {
        self.len == 0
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
    point: Point,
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
    pub fn curve(&self) -> CurveId {
        self.curve
    }

    /// Decode a strict uncompressed SEC1 point (`0x04 || x || y`) on `curve_id`,
    /// rejecting infinity, non-canonical coordinates (`>= p`), and off-curve points.
    pub fn from_sec1_bytes(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Self> {
        let c = curve(curve_id);
        let point = decode_strict_uncompressed(&c, bytes)?;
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
            return Err(CryptoError::InvalidParameterStr("ecdh: point at infinity"));
        }
        if !point.x.lt(&c.p) || !point.y.lt(&c.p) {
            return Err(CryptoError::InvalidParameterStr(
                "ecdh: non-canonical point coordinate",
            ));
        }
        if !point.is_on_curve(&c) {
            return Err(CryptoError::InvalidParameterStr("ecdh: point not on curve"));
        }
        Ok(Self {
            curve: curve_id,
            point,
        })
    }

    #[cfg(test)]
    pub(crate) fn point(&self) -> &Point {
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
    scalar: Bn,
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

impl PartialEq for EcdhPrivateKey {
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

impl Eq for EcdhPrivateKey {}

impl EcdhPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.scalar.zeroize();
    }

    /// Generate a fresh private key on `curve_id` using `rng`.
    pub fn generate(curve_id: CurveId, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let c = curve(curve_id);
        // Sample a private scalar in [1, n-1]. Clear the unused high bits so a
        // draw lies in [0, 2^bitlen(n)) and rejection rate stays negligible
        // (matters for P-521, where field bytes are wider than the order).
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
        Err(CryptoError::StrError("ecdh: failed to sample private key"))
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
            return Err(CryptoError::StrError("ecdh: private key out of range"));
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

    /// Derive the corresponding [`EcdhPublicKey`] (`d * G`).
    pub fn public_key(&self) -> EcdhPublicKey {
        let c = curve(self.curve);
        let point = mul_base(&c, &self.scalar);
        EcdhPublicKey {
            curve: self.curve,
            point,
        }
    }

    /// Compute the ECDH shared secret with `peer`.
    ///
    /// Rejects cross-curve peers with `CryptoError::StrError("ecdh: curve mismatch")`
    /// and scrubs intermediate shared point coordinates before returning.
    pub fn diffie_hellman(&self, peer: &EcdhPublicKey) -> CryptoResult<EcdhSharedSecret> {
        if self.curve != peer.curve {
            return Err(CryptoError::StrError("ecdh: curve mismatch"));
        }
        let c = curve(self.curve);
        if !self.scalar.ct_in_range_1_to(&c.n) {
            return Err(CryptoError::StrError("ecdh: private key out of range"));
        }
        if peer.point.is_infinity() {
            return Err(CryptoError::StrError("ecdh: invalid peer point"));
        }
        let mut shared = peer.point.mul_with(&c, &self.scalar);
        if shared.is_infinity() {
            shared.x.zeroize();
            shared.y.zeroize();
            return Err(CryptoError::StrError("ecdh: shared point at infinity"));
        }
        let width = self.curve.field_bytes();
        let mut buf = [0u8; MAX_FIELD_BYTES];
        write_bn_be_padded(&shared.x, &mut buf[..width]);
        shared.x.zeroize();
        shared.y.zeroize();
        Ok(EcdhSharedSecret {
            buf,
            len: width as u8,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::internal::bn::Bn;
    use alloc::format;
    use alloc::string::String;

    fn hex_bytes(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn bn_hex(s: &str) -> Bn {
        Bn::from_be_bytes(&hex_bytes(s))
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
        let sk_i = EcdhPrivateKey::from_bytes(
            CurveId::P256,
            &hex_bytes("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433"),
        )
        .unwrap();
        let sk_r = EcdhPrivateKey::from_bytes(
            CurveId::P256,
            &hex_bytes("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53"),
        )
        .unwrap();

        // Public keys from the RFC.
        let gix = bn_hex("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180");
        let giy = bn_hex("5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3");
        let grx = bn_hex("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63");
        let gry = bn_hex("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");

        let pub_i = sk_i.public_key();
        let pub_r = sk_r.public_key();
        assert_eq!(
            crate::internal::ec::coord32(&pub_i.point().x),
            crate::internal::ec::coord32(&gix)
        );
        assert_eq!(
            crate::internal::ec::coord32(&pub_i.point().y),
            crate::internal::ec::coord32(&giy)
        );
        assert_eq!(
            crate::internal::ec::coord32(&pub_r.point().x),
            crate::internal::ec::coord32(&grx)
        );
        assert_eq!(
            crate::internal::ec::coord32(&pub_r.point().y),
            crate::internal::ec::coord32(&gry)
        );

        // SEC1 roundtrip on both public keys.
        let pub_i_rt =
            EcdhPublicKey::from_sec1_bytes(CurveId::P256, &pub_i.to_sec1_bytes()).unwrap();
        let pub_r_rt =
            EcdhPublicKey::from_sec1_bytes(CurveId::P256, &pub_r.to_sec1_bytes()).unwrap();
        assert_eq!(pub_i_rt, pub_i);
        assert_eq!(pub_r_rt, pub_r);

        let shared_girx =
            hex_bytes("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");

        let s1 = sk_i.diffie_hellman(&pub_r).unwrap();
        let s2 = sk_r.diffie_hellman(&pub_i).unwrap();
        assert_eq!(s1, s2, "both sides must agree");
        assert_eq!(s1.len(), 32);
        assert!(!s1.is_empty());
        assert_eq!(s1.as_bytes(), shared_girx.as_slice(), "RFC 5903 girx");
    }

    /// RFC 5903 §8.2 — 384-bit Random ECP Group.
    #[test]
    fn rfc5903_p384() {
        let sk_i = EcdhPrivateKey::from_bytes(
            CurveId::P384,
            &hex_bytes(
                "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655
                 E35B538041E649EE3FAEF896783AB194",
            ),
        )
        .unwrap();
        let sk_r = EcdhPrivateKey::from_bytes(
            CurveId::P384,
            &hex_bytes(
                "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942
                 E0308312916B8ED2960E4BD55A7448FC",
            ),
        )
        .unwrap();

        let gix = bn_hex(
            "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6
             DE3AC808ACB4BDB4C88732AEE95F41AA",
        );
        let giy = bn_hex(
            "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38E
             EB9FCFF3C2C947DAE69B4C634573A81C",
        );
        let grx = bn_hex(
            "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D
             0D1AC43A0336DEF96FDA41D0774A3571",
        );
        let gry = bn_hex(
            "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FF
             F83FA40142209DFF5EAAD96DB9E6386C",
        );

        let pub_i = sk_i.public_key();
        let pub_r = sk_r.public_key();
        assert_eq!(
            crate::internal::ec::coord_padded(&pub_i.point().x, 48),
            crate::internal::ec::coord_padded(&gix, 48)
        );
        assert_eq!(
            crate::internal::ec::coord_padded(&pub_i.point().y, 48),
            crate::internal::ec::coord_padded(&giy, 48)
        );
        assert_eq!(
            crate::internal::ec::coord_padded(&pub_r.point().x, 48),
            crate::internal::ec::coord_padded(&grx, 48)
        );
        assert_eq!(
            crate::internal::ec::coord_padded(&pub_r.point().y, 48),
            crate::internal::ec::coord_padded(&gry, 48)
        );

        let shared_girx = hex_bytes(
            "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4
             D603135569B9E9D09CF5D4A270F59746",
        );

        let s1 = sk_i.diffie_hellman(&pub_r).unwrap();
        let s2 = sk_r.diffie_hellman(&pub_i).unwrap();
        assert_eq!(s1, s2, "both sides must agree");
        assert_eq!(s1.len(), 48);
        assert_eq!(s1.as_bytes(), shared_girx.as_slice(), "RFC 5903 P-384 girx");
    }

    /// RFC 5903 §8.3 — 521-bit Random ECP Group.
    #[test]
    fn rfc5903_p521() {
        let sk_i = EcdhPrivateKey::from_bytes(
            CurveId::P521,
            &hex_bytes(
                "0037ADE9319A89F4DABDB3EF411AACCCA5123C61ACAB57B5393DCE47608172A0
                 95AA85A30FE1C2952C6771D937BA9777F5957B2639BAB072462F68C27A57382D
                 4A52",
            ),
        )
        .unwrap();
        let sk_r = EcdhPrivateKey::from_bytes(
            CurveId::P521,
            &hex_bytes(
                "0145BA99A847AF43793FDD0E872E7CDFA16BE30FDC780F97BCCC3F078380201E
                 9C677D600B343757A3BDBF2A3163E4C2F869CCA7458AA4A4EFFC311F5CB15168
                 5EB9",
            ),
        )
        .unwrap();

        let shared_girx = hex_bytes(
            "01144C7D79AE6956BC8EDB8E7C787C4521CB086FA64407F97894E5E6B2D79B04
             D1427E73CA4BAA240A34786859810C06B3C715A3A8CC3151F2BEE417996D19F3
             DDEA",
        );

        let pub_i = sk_i.public_key();
        let pub_r = sk_r.public_key();
        assert_eq!(pub_i.to_sec1_bytes().len(), 133);
        assert_eq!(pub_r.to_sec1_bytes().len(), 133);

        let s1 = sk_i.diffie_hellman(&pub_r).unwrap();
        let s2 = sk_r.diffie_hellman(&pub_i).unwrap();
        assert_eq!(s1, s2, "both sides must agree");
        assert_eq!(s1.len(), 66);
        assert_eq!(s1.as_bytes(), shared_girx.as_slice(), "RFC 5903 P-521 girx");
    }

    /// Key generation, serialization, and key agreement roundtrip across all curves.
    #[test]
    fn generate_roundtrip() {
        let mut rng = CounterRng(0x1234_5678_9abc_def0);
        for id in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let sk1 = EcdhPrivateKey::generate(id, &mut rng).unwrap();
            let sk2 = EcdhPrivateKey::generate(id, &mut rng).unwrap();
            assert_eq!(sk1.curve(), id);
            assert_eq!(sk2.curve(), id);

            let sk1_bytes = sk1.to_bytes();
            assert_eq!(sk1_bytes.len(), id.field_bytes());
            let sk1_rt = EcdhPrivateKey::from_bytes(id, &sk1_bytes).unwrap();
            assert_eq!(sk1_rt, sk1);

            let pk1 = sk1.public_key();
            let pk2 = sk2.public_key();
            assert_eq!(pk1.curve(), id);
            let pk1_sec1 = pk1.to_sec1_bytes();
            assert_eq!(pk1_sec1.len(), 1 + 2 * id.field_bytes());
            assert_eq!(EcdhPublicKey::from_sec1_bytes(id, &pk1_sec1).unwrap(), pk1);

            let s12 = sk1.diffie_hellman(&pk2).unwrap();
            let s21 = sk2.diffie_hellman(&pk1).unwrap();
            assert_eq!(s12, s21);
            assert_eq!(s12.len(), id.field_bytes());
        }
    }

    /// Cross-curve key agreement is rejected immediately.
    #[test]
    fn cross_curve_mismatch_rejected() {
        let mut rng = CounterRng(0x55aa_55aa_1234_5678);
        let curves = [CurveId::P256, CurveId::P384, CurveId::P521];
        let keys: Vec<(EcdhPrivateKey, EcdhPublicKey)> = curves
            .iter()
            .map(|&id| {
                let sk = EcdhPrivateKey::generate(id, &mut rng).unwrap();
                let pk = sk.public_key();
                (sk, pk)
            })
            .collect();

        for i in 0..curves.len() {
            for j in 0..curves.len() {
                if i == j {
                    continue;
                }
                assert_eq!(
                    keys[i].0.diffie_hellman(&keys[j].1).unwrap_err(),
                    CryptoError::StrError("ecdh: curve mismatch")
                );
            }
        }
    }

    /// Invalid private scalars and invalid public points are rejected.
    #[test]
    fn reject_invalid_scalars_and_points() {
        for id in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let c = curve(id);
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
            let mut overlong = vec![0u8; width + 1];
            overlong[width] = 1;
            assert_eq!(
                EcdhPrivateKey::from_bytes(id, &overlong).unwrap_err(),
                CryptoError::InvalidKeySize {
                    expected: expected_key_size,
                    actual: width + 1,
                }
            );
            assert_eq!(
                EcdhPrivateKey::from_bytes(id, &vec![0u8; width]).unwrap_err(),
                CryptoError::StrError("ecdh: private key out of range")
            );
            assert_eq!(
                EcdhPrivateKey::from_bytes(id, &c.n.to_be_bytes_padded(width).unwrap())
                    .unwrap_err(),
                CryptoError::StrError("ecdh: private key out of range")
            );
            assert_eq!(
                EcdhPrivateKey::from_bn(id, Bn::zero()).unwrap_err(),
                CryptoError::StrError("ecdh: private key out of range")
            );
            assert_eq!(
                EcdhPrivateKey::from_bn(id, c.n.clone()).unwrap_err(),
                CryptoError::StrError("ecdh: private key out of range")
            );
            assert_eq!(
                EcdhPrivateKey::from_bn(id, c.n.add(&Bn::one())).unwrap_err(),
                CryptoError::StrError("ecdh: private key out of range")
            );
            assert_eq!(
                EcdhPrivateKey::generate(id, &mut ConstRng(0x00)).unwrap_err(),
                CryptoError::StrError("ecdh: failed to sample private key")
            );
            assert_eq!(
                EcdhPrivateKey::generate(id, &mut ConstRng(0xff)).unwrap_err(),
                CryptoError::StrError("ecdh: failed to sample private key")
            );

            // Minimal scalar `1` is valid and pads to `field_bytes()`.
            let sk_one = EcdhPrivateKey::from_bytes(id, &[1]).unwrap();
            let padded_one = sk_one.to_bytes();
            assert_eq!(padded_one.len(), width);
            assert!(padded_one[..width - 1].iter().all(|&b| b == 0));
            assert_eq!(padded_one[width - 1], 1);

            // Public key validation: empty, infinity, compressed, wrong len, off-curve, >= p.
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &[]).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: bad point encoding")
            );
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &[0x00]).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: bad point encoding")
            );
            for prefix in [0x02u8, 0x03u8] {
                let mut compressed = vec![prefix; 1 + width];
                compressed[1..].copy_from_slice(&crate::internal::ec::coord_padded(&c.gx, width));
                assert_eq!(
                    EcdhPublicKey::from_sec1_bytes(id, &compressed).unwrap_err(),
                    CryptoError::InvalidParameterStr("ec: bad point encoding")
                );
            }
            assert_eq!(
                EcdhPublicKey::from_point(id, Point::infinity()).unwrap_err(),
                CryptoError::InvalidParameterStr("ecdh: point at infinity")
            );

            // Non-canonical coordinates (x >= p or y >= p) rejected by both constructors.
            let non_canon_x = Point {
                x: c.gx.add(&c.p),
                y: c.gy.clone(),
                infinity: false,
            };
            let non_canon_y = Point {
                x: c.gx.clone(),
                y: c.gy.add(&c.p),
                infinity: false,
            };
            assert_eq!(
                EcdhPublicKey::from_point(id, non_canon_x).unwrap_err(),
                CryptoError::InvalidParameterStr("ecdh: non-canonical point coordinate")
            );
            assert_eq!(
                EcdhPublicKey::from_point(id, non_canon_y).unwrap_err(),
                CryptoError::InvalidParameterStr("ecdh: non-canonical point coordinate")
            );

            // True non-canonical SEC1 encoding: find an actual on-curve point (x, y)
            // with small x so (x + p, y) fits in `width` bytes and still satisfies
            // the curve equation mod p (proving only canonicality rejects it).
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
            assert!(EcdhPublicKey::from_sec1_bytes(id, &sec1_canon).is_ok());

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
                EcdhPublicKey::from_sec1_bytes(id, &sec1_non_canon).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: non-canonical point coordinate")
            );

            // Off-curve point with canonical coordinates.
            let off_curve = Point {
                x: c.gx.clone(),
                y: c.gy.add(&Bn::one()).modulus(&c.p),
                infinity: false,
            };
            assert_eq!(
                EcdhPublicKey::from_point(id, off_curve.clone()).unwrap_err(),
                CryptoError::InvalidParameterStr("ecdh: point not on curve")
            );
            let mut sec1_off = vec![0u8; 1 + 2 * width];
            sec1_off[0] = 0x04;
            write_bn_be_padded(&off_curve.x, &mut sec1_off[1..1 + width]);
            write_bn_be_padded(&off_curve.y, &mut sec1_off[1 + width..]);
            assert_eq!(
                EcdhPublicKey::from_sec1_bytes(id, &sec1_off).unwrap_err(),
                CryptoError::InvalidParameterStr("ec: point not on curve")
            );
        }
    }

    /// Debug formatting redacts private/shared secrets, equality is constant-time,
    /// and zeroization clears internal secret buffers.
    #[test]
    fn zeroize_and_debug_redaction() {
        assert!(core::mem::needs_drop::<EcdhPrivateKey>());
        assert!(core::mem::needs_drop::<EcdhSharedSecret>());
        let mut sk1 = EcdhPrivateKey::from_bytes(
            CurveId::P256,
            &hex_bytes("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433"),
        )
        .unwrap();
        let sk2 = EcdhPrivateKey::from_bytes(
            CurveId::P256,
            &hex_bytes("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53"),
        )
        .unwrap();
        let sk_p384 = EcdhPrivateKey::from_bytes(CurveId::P384, &[1]).unwrap();

        assert_eq!(sk1, sk1.clone());
        assert_ne!(sk1, sk2);
        assert_ne!(sk1, sk_p384);

        let pk1 = sk1.public_key();
        let pk2 = sk2.public_key();
        let mut shared = sk1.diffie_hellman(&pk2).unwrap();
        let shared2 = sk2.diffie_hellman(&pk1).unwrap();
        assert_eq!(shared, shared2);

        let sk_dbg = format!("{sk1:?}");
        assert_eq!(sk_dbg, "EcdhPrivateKey { curve: P256, .. }");

        let pk_dbg = format!("{pk1:?}");
        assert_eq!(pk_dbg, "EcdhPublicKey { curve: P256, .. }");

        let ss_dbg = format!("{shared:?}");
        assert_eq!(ss_dbg, "EcdhSharedSecret { len: 32, .. }");

        sk1.zeroize_secrets();
        assert!(sk1.scalar.is_zero());
        assert!(sk1.scalar.limbs.is_empty());

        shared.zeroize_secrets();
        assert_eq!(shared.buf, [0u8; MAX_FIELD_BYTES]);
        assert_eq!(shared.len, 0);
        assert!(shared.is_empty());
        assert!(shared.as_bytes().is_empty());
    }
}
