#![forbid(unsafe_code)]
//! SM2 elliptic-curve cryptography over SM2-P-256.
//!
//! * digital signature (GM/T 0003.2, [`Sm2PrivateKey::sign`]/[`Sm2PublicKey::verify`]):
//!   ZA = SM3(ENTL || ID || a || b || xG || yG || xA || yA),
//!   e = SM3(ZA || M), r = (e + x1) mod n,
//!   s = ((1 + d)^-1 * (k - r d)) mod n;
//! * public-key encryption (GB/T 32918.4-2016, [`Sm2PublicKey::encrypt`]/[`Sm2PrivateKey::decrypt`], [`crypt`]);
//! * key exchange with optional confirmation (GB/T 32918.3-2016, [`kap`]).
//!
//! All three reuse the SM3 implementation, which dispatches to the ported
//! x86_64 asm when the `asm` feature is enabled.

#[cfg(feature = "alloc")]
pub mod crypt;
#[cfg(feature = "alloc")]
pub mod kap;

use crate::error::{CryptoError, CryptoResult};
use crate::hash::sm3::sum_sm3;
use crate::internal::bn::Bn;
use crate::internal::ec::{coord32, Curve, Point};
use crate::rng::CryptoRng;

use alloc::string::String;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};
/// Default user identity used for ZA in the GM/T sample vectors.
pub const DEFAULT_ID: &[u8] = b"1234567812345678";

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bn_hex(s: &str) -> Bn {
    Bn::from_be_bytes(&hex_to_bytes(s))
}

/// SM2-P-256 curve parameters (GM/T 0003.1).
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

/// `ZA` over an explicit curve (the GB/T worked examples use the
/// GB/T 32918.1 annex A example curve).
pub(crate) fn compute_za_on(c: &Curve, id: &[u8], pub_key: &Point) -> [u8; 32] {
    assert!(pub_key.infinity || pub_key.is_on_curve(c));
    let mut buf = Vec::with_capacity(2 + id.len() + 32 * 6);
    let entl = (id.len() * 8) as u16;
    buf.extend_from_slice(&entl.to_be_bytes());
    buf.extend_from_slice(id);
    buf.extend_from_slice(&coord32(&c.a));
    buf.extend_from_slice(&coord32(&c.b));
    buf.extend_from_slice(&coord32(&c.gx));
    buf.extend_from_slice(&coord32(&c.gy));
    buf.extend_from_slice(&coord32(&pub_key.x));
    buf.extend_from_slice(&coord32(&pub_key.y));
    sum_sm3(&buf)
}

/// `e = SM3(ZA || M)` as an integer.
fn digest_e(za: &[u8; 32], msg: &[u8]) -> Bn {
    let mut buf = Vec::with_capacity(32 + msg.len());
    buf.extend_from_slice(za);
    buf.extend_from_slice(msg);
    Bn::from_be_bytes(&sum_sm3(&buf))
}

/// Sample `k` in `[1, n-1]`.
pub(crate) fn sample_k(n: &Bn, rng: &mut impl CryptoRng) -> CryptoResult<Bn> {
    let mut buf = Zeroizing::new([0u8; 32]);
    for _ in 0..128 {
        rng.try_fill_bytes(&mut *buf)?;
        let mut k = Bn::from_be_bytes(&*buf);
        if k.ct_in_range_1_to(n) {
            return Ok(k);
        }
        k.zeroize();
    }
    Err(CryptoError::StrError("sm2: failed to sample nonce"))
}

/// SM2 digital signature `(r, s)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sm2Signature {
    r: Bn,
    s: Bn,
}

impl Sm2Signature {
    /// Construct a signature from big-endian `(r, s)` component bytes.
    /// Rejects empty slices or zero values.
    pub fn from_components(r: &[u8], s: &[u8]) -> CryptoResult<Self> {
        if r.is_empty() || s.is_empty() {
            return Err(CryptoError::InvalidParameterStr(
                "sm2: empty signature component",
            ));
        }
        Self::from_bn(Bn::from_be_bytes(r), Bn::from_be_bytes(s))
    }

    pub(crate) fn from_bn(r: Bn, s: Bn) -> CryptoResult<Self> {
        if r.is_zero() || s.is_zero() {
            return Err(CryptoError::InvalidParameterStr(
                "sm2: signature component is zero",
            ));
        }
        Ok(Self { r, s })
    }

    /// Minimal big-endian bytes of `r`.
    pub fn r_bytes(&self) -> Vec<u8> {
        self.r.to_be_bytes()
    }

    /// Minimal big-endian bytes of `s`.
    pub fn s_bytes(&self) -> Vec<u8> {
        self.s.to_be_bytes()
    }

    /// Encode as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub fn to_der(&self) -> Vec<u8> {
        crate::internal::ec::encode_der_sig(&self.r, &self.s)
    }

    /// Decode from ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub fn from_der(der: &[u8]) -> CryptoResult<Self> {
        let (r, s) = crate::internal::ec::decode_der_sig(der)?;
        Self::from_bn(r, s)
    }

    /// Encode as fixed-width 64-byte big-endian `r || s`.
    pub fn to_fixed_bytes(&self) -> CryptoResult<[u8; 64]> {
        let r = self.r.to_be_bytes_padded(32)?;
        let s = self.s.to_be_bytes_padded(32)?;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&r);
        out[32..].copy_from_slice(&s);
        Ok(out)
    }

    /// Decode from fixed-width 64-byte big-endian `r || s`.
    pub fn from_fixed_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != 64 {
            return Err(CryptoError::InvalidLength);
        }
        Self::from_components(&bytes[..32], &bytes[32..])
    }
}

/// SM2-P-256 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct Sm2PublicKey {
    point: Point,
}

impl core::fmt::Debug for Sm2PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sm2PublicKey")
            .field("curve", &"SM2-P-256")
            .finish()
    }
}

impl Sm2PublicKey {
    /// Decode a canonical uncompressed SEC1 public key (`0x04 || x || y`) on SM2-P-256.
    pub fn from_sec1_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        let c = sm2_curve();
        let point = crate::internal::ec::decode_strict_uncompressed(&c, bytes)?;
        Ok(Self { point })
    }

    /// Encode as an uncompressed SEC1 point (`0x04 || x || y`, 65 bytes).
    pub fn to_sec1_bytes(&self) -> Vec<u8> {
        self.point.to_bytes_with(&sm2_curve())
    }

    #[cfg(test)]
    pub(crate) fn from_point(point: Point) -> CryptoResult<Self> {
        let c = sm2_curve();
        if point.is_infinity() || !point.x.lt(&c.p) || !point.y.lt(&c.p) || !point.is_on_curve(&c) {
            return Err(CryptoError::InvalidParameterStr("sm2: invalid public key"));
        }
        Ok(Self { point })
    }

    #[cfg(any(feature = "alloc", test))]
    pub(crate) fn point(&self) -> &Point {
        &self.point
    }

    /// `ZA = SM3(ENTL || ID || a || b || xG || yG || xA || yA)` over SM2-P-256.
    pub fn compute_za(&self, id: &[u8]) -> [u8; 32] {
        compute_za_on(&sm2_curve(), id, &self.point)
    }

    /// Verify an SM2 signature over `msg` and user identity `id`.
    pub fn verify(&self, msg: &[u8], id: &[u8], sig: &Sm2Signature) -> CryptoResult<()> {
        let c = sm2_curve();
        let n = &c.n;
        if self.point.is_infinity() || !self.point.is_on_curve(&c) {
            return Err(CryptoError::AuthenticationFailed);
        }
        if sig.r.is_zero() || !sig.r.lt(n) || sig.s.is_zero() || !sig.s.lt(n) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let za = compute_za_on(&c, id, &self.point);
        let e = digest_e(&za, msg);
        let t = sig.r.add(&sig.s).modulus(n);
        if t.is_zero() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let g = crate::internal::ec::generator(&c);
        let sg = g.mul_with(&c, &sig.s);
        let tp = self.point.mul_with(&c, &t);
        let point = sg.add_with(&c, &tp);
        if point.is_infinity() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let x1 = point.x.modulus(n);
        let rr = e.add(&x1).modulus(n);
        if rr == sig.r {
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
    pub fn encrypt(&self, msg: &[u8], rng: &mut impl CryptoRng) -> CryptoResult<Vec<u8>> {
        crypt::encrypt(&sm2_curve(), &self.point, msg, rng)
    }

    /// Encrypt `msg` on SM2-P-256 in the raw `0x04 || x1 || y1 || C3 || C2` form.
    #[cfg(feature = "alloc")]
    pub fn encrypt_raw(&self, msg: &[u8], rng: &mut impl CryptoRng) -> CryptoResult<Vec<u8>> {
        crypt::encrypt_raw(&sm2_curve(), &self.point, msg, rng)
    }
}

/// SM2-P-256 private key (`1 <= d <= n - 2`).
#[derive(Clone)]
pub struct Sm2PrivateKey {
    scalar: Bn,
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

impl PartialEq for Sm2PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        let a = self.to_bytes();
        let b = other.to_bytes();
        crate::utils::subtle::constant_time_eq(&*a, &*b)
    }
}

impl Eq for Sm2PrivateKey {}

impl Sm2PrivateKey {
    fn zeroize_secrets(&mut self) {
        self.scalar.zeroize();
    }

    /// Generate a fresh SM2-P-256 private key uniformly in `[1, n - 2]`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let c = sm2_curve();
        let n_minus_1 = c.n.sub(&Bn::one())?;
        let mut buf = Zeroizing::new([0u8; 32]);
        for _ in 0..128 {
            rng.try_fill_bytes(&mut *buf)?;
            let mut d = Bn::from_be_bytes(&*buf);
            if d.ct_in_range_1_to(&n_minus_1) {
                return Ok(Self { scalar: d });
            }
            d.zeroize();
        }
        Err(CryptoError::StrError("sm2: failed to sample private key"))
    }

    /// Parse a big-endian private scalar (1..=32 bytes, `1 <= d <= n - 2`).
    pub fn from_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.is_empty() || bytes.len() > 32 {
            return Err(CryptoError::InvalidKeySize {
                expected: "1..=32 bytes",
                actual: bytes.len(),
            });
        }
        Self::from_bn(Bn::from_be_bytes(bytes))
    }

    pub(crate) fn from_bn(mut scalar: Bn) -> CryptoResult<Self> {
        let c = sm2_curve();
        let n_minus_1 = c.n.sub(&Bn::one())?;
        if !scalar.ct_in_range_1_to(&n_minus_1) {
            scalar.zeroize();
            return Err(CryptoError::StrError("sm2: private key out of range"));
        }
        Ok(Self { scalar })
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn scalar(&self) -> &Bn {
        &self.scalar
    }

    /// Export the private scalar as 32 big-endian bytes wrapped in [`Zeroizing`].
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            let limb = self.scalar.limbs.get(i / 8).copied().unwrap_or(0);
            out[31 - i] = (limb >> ((i % 8) * 8)) as u8;
        }
        out
    }

    /// Derive the corresponding SM2-P-256 public key `[d]G`.
    pub fn public_key(&self) -> Sm2PublicKey {
        let c = sm2_curve();
        let point = crate::internal::ec::mul_base(&c, &self.scalar);
        Sm2PublicKey { point }
    }

    /// Sign `msg` under user identity `id`.
    pub fn sign(
        &self,
        msg: &[u8],
        id: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Sm2Signature> {
        let c = sm2_curve();
        let n = &c.n;
        let one_plus_d = Zeroizing::new(self.scalar.add_mod_consttime(&Bn::one(), n));
        let inv = Zeroizing::new(one_plus_d.mod_inv_prime_consttime(n)?);

        let pub_key = crate::internal::ec::mul_base(&c, &self.scalar);
        let za = compute_za_on(&c, id, &pub_key);
        let e = digest_e(&za, msg);

        for _ in 0..128 {
            let k = Zeroizing::new(sample_k(n, rng)?);
            let kg = crate::internal::ec::mul_base(&c, &k);
            if kg.is_infinity() {
                continue;
            }
            let x1 = kg.x.modulus(n);
            let r = e.add(&x1).modulus(n);
            if r.is_zero() {
                continue;
            }
            // t = r + k mod n == 0  =>  restart
            let t = Zeroizing::new(r.add_mod_consttime(&k, n));
            if t.is_zero() {
                continue;
            }
            // s = (1+d)^-1 * (k - r d) mod n
            let rd = Zeroizing::new(r.mod_mul_odd_consttime(&self.scalar, n)?);
            let k_minus_rd = Zeroizing::new(k.sub_mod_consttime(&rd, n));
            let s = inv.mod_mul_odd_consttime(&k_minus_rd, n)?;
            if s.is_zero() {
                continue;
            }
            return Ok(Sm2Signature { r, s });
        }
        Err(CryptoError::StrError("sm2: failed to produce signature"))
    }

    /// Sign `msg` under [`DEFAULT_ID`].
    pub fn sign_default_id(
        &self,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Sm2Signature> {
        self.sign(msg, DEFAULT_ID, rng)
    }

    /// Decrypt an OpenSSL-compatible DER ciphertext on SM2-P-256.
    #[cfg(feature = "alloc")]
    pub fn decrypt(&self, ct: &[u8]) -> CryptoResult<Vec<u8>> {
        crypt::decrypt(&sm2_curve(), &self.scalar, ct)
    }

    /// Decrypt a raw `0x04 || x1 || y1 || C3 || C2` ciphertext on SM2-P-256.
    #[cfg(feature = "alloc")]
    pub fn decrypt_raw(&self, ct: &[u8]) -> CryptoResult<Vec<u8>> {
        crypt::decrypt_raw(&sm2_curve(), &self.scalar, ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedK {
        k: Vec<u8>,
        used: bool,
    }
    impl CryptoRng for FixedK {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            if !self.used {
                let n = out.len().min(self.k.len());
                out[..n].copy_from_slice(&self.k[..n]);
                self.used = true;
            } else {
                for b in out.iter_mut() {
                    *b = 0;
                }
            }
            Ok(())
        }
    }

    /// GM/T 0003.5 sample: d, M = "message digest", ID = "1234567812345678".
    #[test]
    fn gmt_sample_message_digest() {
        let sk = Sm2PrivateKey::from_bytes(&hex_to_bytes(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
        ))
        .unwrap();
        // Sample k from the GM/T 0003.5 appendix.
        let k = bn_hex("59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21");
        let msg = b"message digest";

        let pk = sk.public_key();
        // Public key from the GM/T sample.
        let expect_x = bn_hex("09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020");
        let expect_y = bn_hex("CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13");
        assert_eq!(coord32(&pk.point().x), coord32(&expect_x), "Px");
        assert_eq!(coord32(&pk.point().y), coord32(&expect_y), "Py");
        let sec1 = pk.to_sec1_bytes();
        assert_eq!(Sm2PublicKey::from_sec1_bytes(&sec1).unwrap(), pk);

        let mut rng = FixedK {
            k: k.to_be_bytes_padded(32).unwrap(),
            used: false,
        };
        let sig = sk.sign_default_id(msg, &mut rng).unwrap();

        // Expected signature from GM/T 0003.5.
        let expect_r = bn_hex("F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3");
        let expect_s = bn_hex("B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA");
        assert_eq!(coord32(&sig.r), coord32(&expect_r), "r");
        assert_eq!(coord32(&sig.s), coord32(&expect_s), "s");

        let fixed = sig.to_fixed_bytes().unwrap();
        assert_eq!(Sm2Signature::from_fixed_bytes(&fixed).unwrap(), sig);
        let der = sig.to_der();
        assert_eq!(Sm2Signature::from_der(&der).unwrap(), sig);
        assert_eq!(
            Sm2Signature::from_components(&sig.r_bytes(), &sig.s_bytes()).unwrap(),
            sig
        );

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
        let sk = Sm2PrivateKey::from_bytes(&hex_to_bytes(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
        ))
        .unwrap();
        let pk = sk.public_key();
        let za = pk.compute_za(DEFAULT_ID);
        let expect =
            hex_to_bytes("B2E14C5C79C6DF5B85F4FE7ED8DB7A262B9DA7E07CCB0EA9F4747B8CCDA8A4F3");
        assert_eq!(&za[..], &expect[..], "ZA");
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
        let sk = Sm2PrivateKey::from_bytes(&hex_to_bytes(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
        ))
        .unwrap();
        let pk = sk.public_key();
        let msg = b"broken rng must fail";
        let expected_keygen_err = CryptoError::StrError("sm2: failed to sample private key");
        let expected_err = CryptoError::StrError("sm2: failed to sample nonce");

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

        // Boundary: 127 invalid draws followed by a valid draw on attempt 128 succeeds.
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
        let c = sm2_curve();
        let n = &c.n;
        let d = bn_hex("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let sk = Sm2PrivateKey::from_bn(d.clone()).unwrap();
        let pk = sk.public_key();
        let msg = b"sm2 wrap-around regression message";
        let za = pk.compute_za(DEFAULT_ID);
        let e = digest_e(&za, msg);
        let inv_ref = d.add(&Bn::one()).modulus(n).mod_inverse(n).unwrap();

        // Case 1: tiny k = 1 guarantees k < (r * d mod n) wrap-around.
        let k_wrap = Bn::one();
        // Case 2: huge k = n - 2 guarantees k >= (r * d mod n) without wrap-around.
        let k_nowrap = n.sub(&Bn::from_u64(2)).unwrap();

        for (expect_wrap, k) in [(true, k_wrap), (false, k_nowrap)] {
            let kg = crate::internal::ec::mul_base(&c, &k);
            let expect_r = e.add(&kg.x.modulus(n)).modulus(n);
            let rd = expect_r.modmul(&d, n);
            assert_eq!(k.lt(&rd), expect_wrap, "wrap predicate mismatch");

            let k_minus_rd = if k.lt(&rd) {
                n.sub(&rd.sub(&k).unwrap()).unwrap()
            } else {
                k.sub(&rd).unwrap()
            };
            let expect_s = inv_ref.modmul(&k_minus_rd, n);

            let mut rng = FixedK {
                k: k.to_be_bytes_padded(32).unwrap(),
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

        let c = sm2_curve();
        let n = &c.n;
        let n_minus_1 = n.sub(&Bn::one()).unwrap();
        let n_minus_2 = n.sub(&Bn::from_u64(2)).unwrap();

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

        // Reject d = 0, n - 1, n, 2n - 1, 2n.
        for bad_d in [
            Bn::zero(),
            n_minus_1.clone(),
            n.clone(),
            n.add(&n_minus_1),
            n.add(n),
        ] {
            assert_eq!(
                Sm2PrivateKey::from_bn(bad_d).unwrap_err(),
                CryptoError::StrError("sm2: private key out of range")
            );
        }
        assert_eq!(
            Sm2PrivateKey::from_bytes(&n_minus_1.to_be_bytes_padded(32).unwrap()).unwrap_err(),
            CryptoError::StrError("sm2: private key out of range")
        );

        // Accept exact boundaries d = 1 and d = n - 2.
        let sk_min = Sm2PrivateKey::from_bytes(&[1]).unwrap();
        assert_eq!(sk_min.to_bytes()[31], 1);
        let sk_max = Sm2PrivateKey::from_bytes(&n_minus_2.to_be_bytes_padded(32).unwrap()).unwrap();
        assert_ne!(sk_min, sk_max);

        // Redacted Debug and zeroize on scalar.
        let d = bn_hex("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let mut sk = Sm2PrivateKey::from_bn(d.clone()).unwrap();
        let formatted = alloc::format!("{sk:?}");
        assert_eq!(formatted, "Sm2PrivateKey { scalar: \"<redacted>\" }");
        for &limb in &d.limbs {
            assert!(!formatted.contains(&alloc::format!("{limb}")));
            assert!(!formatted.contains(&alloc::format!("{limb:x}")));
        }

        let pk = sk.public_key();
        let pk_fmt = alloc::format!("{pk:?}");
        assert_eq!(pk_fmt, "Sm2PublicKey { curve: \"SM2-P-256\" }");

        assert!(!sk.scalar.is_zero());
        sk.zeroize_secrets();
        assert!(sk.scalar.is_zero());
    }

    #[test]
    fn public_key_and_signature_validation() {
        let c = sm2_curve();
        let sk = Sm2PrivateKey::from_bytes(&hex_to_bytes(
            "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8",
        ))
        .unwrap();
        let pk = sk.public_key();

        // Reject infinity, wrong prefix, wrong length, off-curve, non-canonical coordinates.
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&[]).unwrap_err(),
            CryptoError::InvalidParameterStr("ec: bad point encoding")
        );
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&[0x00]).unwrap_err(),
            CryptoError::InvalidParameterStr("ec: bad point encoding")
        );
        let mut bad_sec1 = pk.to_sec1_bytes();
        bad_sec1[0] = 0x02;
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&bad_sec1).unwrap_err(),
            CryptoError::InvalidParameterStr("ec: bad point encoding")
        );
        let mut off_curve = pk.to_sec1_bytes();
        off_curve[64] ^= 0x01;
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&off_curve).unwrap_err(),
            CryptoError::InvalidParameterStr("ec: point not on curve")
        );

        // True non-canonical SEC1 encoding: lift an on-curve SM2 point (x, y) to (x + p, y)
        // where x + p fits in 32 bytes (2^256 - p > 2^224 on SM2-P-256).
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
            .expect("SM2-P-256 has a small-x point");

        let mut canonical = alloc::vec![0x04u8];
        canonical.extend_from_slice(&x_small.to_be_bytes_padded(32).unwrap());
        canonical.extend_from_slice(&y_valid.to_be_bytes_padded(32).unwrap());
        assert!(Sm2PublicKey::from_sec1_bytes(&canonical).is_ok());

        let x_plus_p = x_small.add(&c.p);
        assert!(x_plus_p.byte_len() <= 32);
        let lifted = Point {
            x: x_plus_p.clone(),
            y: y_valid.clone(),
            infinity: false,
        };
        assert!(lifted.is_on_curve(&c));

        let mut non_canonical = alloc::vec![0x04u8];
        non_canonical.extend_from_slice(&x_plus_p.to_be_bytes_padded(32).unwrap());
        non_canonical.extend_from_slice(&y_valid.to_be_bytes_padded(32).unwrap());
        assert_eq!(
            Sm2PublicKey::from_sec1_bytes(&non_canonical).unwrap_err(),
            CryptoError::InvalidParameterStr("ec: non-canonical point coordinate")
        );
        assert_eq!(
            Sm2PublicKey::from_point(Point::infinity()).unwrap_err(),
            CryptoError::InvalidParameterStr("sm2: invalid public key")
        );
        assert_eq!(Sm2PublicKey::from_point(pk.point().clone()).unwrap(), pk);

        // Signature parsing validation.
        assert_eq!(
            Sm2Signature::from_components(&[], &[1]).unwrap_err(),
            CryptoError::InvalidParameterStr("sm2: empty signature component")
        );
        assert_eq!(
            Sm2Signature::from_components(&[1], &[]).unwrap_err(),
            CryptoError::InvalidParameterStr("sm2: empty signature component")
        );
        assert_eq!(
            Sm2Signature::from_components(&[0; 32], &[1]).unwrap_err(),
            CryptoError::InvalidParameterStr("sm2: signature component is zero")
        );
        assert_eq!(
            Sm2Signature::from_components(&[1], &[0; 32]).unwrap_err(),
            CryptoError::InvalidParameterStr("sm2: signature component is zero")
        );
        assert_eq!(
            Sm2Signature::from_fixed_bytes(&[1u8; 63]).unwrap_err(),
            CryptoError::InvalidLength
        );
        assert_eq!(
            Sm2Signature::from_fixed_bytes(&[0u8; 64]).unwrap_err(),
            CryptoError::InvalidParameterStr("sm2: signature component is zero")
        );
        assert_eq!(
            Sm2Signature::from_der(&[]).unwrap_err(),
            CryptoError::InvalidParameterStr("der: invalid tag")
        );
        assert_eq!(
            Sm2Signature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]).unwrap_err(),
            CryptoError::InvalidParameterStr("sm2: signature component is zero")
        );

        // Signature with r >= n is rejected by verify with AuthenticationFailed.
        let oob_sig = Sm2Signature::from_bn(c.n.clone(), Bn::one()).unwrap();
        assert_eq!(
            pk.verify_default_id(b"msg", &oob_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
