//! ML-DSA (FIPS 204) module-lattice digital signature algorithm.
//!
//! Pure Rust port of the ML-DSA operations in OpenSSL 3.5
//! (`crypto/ml_dsa/*`), covering ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! # Example
//!
//! ```
//! use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
//!
//! let seed = [7u8; 32];
//! let sk = MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa65, &seed).unwrap();
//! let pk = sk.public_key();
//! let sig = sk.sign(b"hello", b"ctx", None).unwrap();
//! pk.verify(b"hello", b"ctx", &sig).unwrap();
//! ```
//!
//! # Message encoding
//!
//! [`MlDsaPrivateKey::sign`] / [`MlDsaPublicKey::verify`] implement the *pure*
//! signature scheme of FIPS 204 §5.2: the message representative is
//! `M' = 0x00 || len(ctx) || ctx || message` with `ctx.len() ≤ 255`.
//!
//! The internal routines also accept a pre-formed message representative
//! ([`MlDsaPrivateKey::sign_prehashed`] / [`MlDsaPublicKey::verify_prehashed`])
//! matching OpenSSL's `message-encoding:0` and `mu:1` test modes, and FIPS 204
//! HashML-DSA (§5.4, `M' = 0x01 || len(ctx) || ctx || oid_der || ph`) is
//! supported directly via [`MlDsaPrivateKey::sign_prehashed_oid`] /
//! [`MlDsaPublicKey::verify_prehashed_oid`].
//!
//! # Randomness
//!
//! [`MlDsaPrivateKey::sign_hedged`] draws fresh 32-byte randomness from a
//! [`crate::rng::CryptoRng`] (FIPS 204 §5.2 hedged default). With
//! [`MlDsaPrivateKey::sign`], `rnd: Some(&[u8; 32])` produces a hedged
//! signature while `rnd: None` is the deterministic mode (`rnd = 0^256`) from
//! FIPS 204 Algorithm 2.
//!
//! # Constant-time notes
//!
//! Comparisons of `z`/`r0`/hint counts in signing and the final `c_tilde`
//! comparison in verification use branch-light logic; the rejection-sampling
//! loops themselves are **variable time by design** (FIPS 204 §3.6.3), as in
//! the OpenSSL reference.

mod encode;
mod ntt;
mod params;
mod poly;
mod sample;
mod sign;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, CryptoResult};
pub use params::{MlDsaVariant, MAX_CONTEXT_STRING_LEN};

#[cfg(crown_x86_64_asm_exp)]
mod asm;

use params::params as lookup_params;

/// Encoded public-key size in bytes for `variant`.
pub const fn public_key_size(variant: MlDsaVariant) -> usize {
    lookup_params(variant).pk_len
}

/// Encoded private-key size in bytes for `variant`.
pub const fn private_key_size(variant: MlDsaVariant) -> usize {
    lookup_params(variant).sk_len
}

/// Encoded signature size in bytes for `variant`.
pub const fn signature_size(variant: MlDsaVariant) -> usize {
    lookup_params(variant).sig_len
}

/// An ML-DSA public key (FIPS 204 `pkEncode` bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MlDsaPublicKey {
    variant: MlDsaVariant,
    bytes: Vec<u8>,
}

impl core::fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaPublicKey")
            .field("variant", &self.variant)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl AsRef<[u8]> for MlDsaPublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// An ML-DSA private key (FIPS 204 `skEncode` bytes).
#[derive(Clone)]
pub struct MlDsaPrivateKey {
    variant: MlDsaVariant,
    bytes: Vec<u8>,
}

impl PartialEq for MlDsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.variant == other.variant
            && crate::utils::subtle::constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for MlDsaPrivateKey {}

impl core::fmt::Debug for MlDsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaPrivateKey")
            .field("variant", &self.variant)
            .finish_non_exhaustive()
    }
}

impl Drop for MlDsaPrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for MlDsaPrivateKey {}

impl MlDsaPublicKey {
    /// The parameter set this key belongs to.
    pub const fn variant(&self) -> MlDsaVariant {
        self.variant
    }

    /// Borrow the raw FIPS 204 `pkEncode` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// FIPS 204 `pkEncode` output.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// FIPS 204 `pkDecode` (length-checked).
    pub fn from_bytes(variant: MlDsaVariant, bytes: &[u8]) -> CryptoResult<Self> {
        let p = lookup_params(variant);
        if bytes.len() != p.pk_len {
            return Err(CryptoError::InvalidKeySize {
                expected: "the ML-DSA public key length",
                actual: bytes.len(),
            });
        }
        // Validate the packing (t1 coefficients fit in 10 bits by construction,
        // but reject a wrong length early).
        encode::pk_decode(bytes, p.k).ok_or(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidEncoding,
        ))?;
        Ok(MlDsaPublicKey {
            variant,
            bytes: bytes.to_vec(),
        })
    }

    /// Verify a pure ML-DSA signature over `message` with context `ctx`
    /// (FIPS 204 Algorithm 3 `ML-DSA.Verify`).
    ///
    /// # Errors
    ///
    /// Returns `Ok(())` when valid, `Err(CryptoError::AuthenticationFailed)`
    /// when verification fails, or another error for malformed inputs (such as
    /// an over-long context string).
    pub fn verify(&self, message: &[u8], ctx: &[u8], sig: &[u8]) -> CryptoResult<()> {
        let m_prime = sign::encode_pure(message, ctx)?;
        self.verify_prehashed(&m_prime, sig)
    }

    /// Verify a FIPS 204 §5.4 HashML-DSA signature over pre-hashed digest `ph`
    /// with DER-encoded hash algorithm OID `oid_der` (`0x06 || len || value`)
    /// and context `ctx`: `M' = 0x01 || len(ctx) || ctx || oid_der || ph`.
    pub fn verify_prehashed_oid(
        &self,
        oid_der: &[u8],
        ph: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> CryptoResult<()> {
        let m_prime = sign::encode_prehashed_oid(oid_der, ph, ctx)?;
        self.verify_prehashed(&m_prime, sig)
    }

    /// Verify a signature over a pre-formed message representative `M'`
    /// (FIPS 204 Algorithm 8 `ML-DSA.Verify_internal`).
    pub fn verify_prehashed(&self, m_prime: &[u8], sig: &[u8]) -> CryptoResult<()> {
        let p = lookup_params(self.variant);
        if sig.len() != p.sig_len {
            return Err(CryptoError::AuthenticationFailed);
        }
        let pub_exp = sign::expand_pub(&p, &self.bytes)?;
        if sign::verify_internal(&p, &pub_exp, m_prime, sig, false)? {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }

    /// Verify when the caller already holds the 64-byte message representative μ
    /// (OpenSSL `mu:1` mode).
    pub fn verify_mu(&self, mu: &[u8], sig: &[u8]) -> CryptoResult<()> {
        let p = lookup_params(self.variant);
        if sig.len() != p.sig_len {
            return Err(CryptoError::AuthenticationFailed);
        }
        let pub_exp = sign::expand_pub(&p, &self.bytes)?;
        if sign::verify_internal(&p, &pub_exp, mu, sig, true)? {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

impl MlDsaPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.bytes.zeroize();
    }

    /// Generate a random ML-DSA private key using `rng`.
    ///
    /// Draws a 32-byte seed from `rng` and delegates to [`Self::from_seed`].
    pub fn generate(
        variant: MlDsaVariant,
        rng: &mut impl crate::rng::CryptoRng,
    ) -> CryptoResult<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *seed)?;
        Self::from_seed(variant, &seed)
    }

    /// Generate an ML-DSA private key deterministically from a 32-byte seed
    /// (FIPS 204 Algorithm 6 `ML-DSA.KeyGen_internal`).
    pub fn from_seed(variant: MlDsaVariant, seed: &[u8; 32]) -> CryptoResult<Self> {
        let p = lookup_params(variant);
        let (_pk, sk) = sign::keygen_internal(&p, seed)?;
        Ok(MlDsaPrivateKey { variant, bytes: sk })
    }

    /// The parameter set this key belongs to.
    pub const fn variant(&self) -> MlDsaVariant {
        self.variant
    }

    /// FIPS 204 `skEncode` output, wrapped so the copy is zeroized on drop.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.bytes.clone())
    }

    /// FIPS 204 `skDecode` (length, coefficient-range, and `tr = SHAKE256(pk)` checked).
    pub fn from_bytes(variant: MlDsaVariant, bytes: &[u8]) -> CryptoResult<Self> {
        let p = lookup_params(variant);
        if bytes.len() != p.sk_len {
            return Err(CryptoError::InvalidKeySize {
                expected: "the ML-DSA private key length",
                actual: bytes.len(),
            });
        }
        sign::validate_priv(&p, bytes)?;
        Ok(MlDsaPrivateKey {
            variant,
            bytes: bytes.to_vec(),
        })
    }

    /// Derive the matching public key (FIPS 204 `pkEncode`).
    #[must_use]
    pub fn public_key(&self) -> MlDsaPublicKey {
        let p = lookup_params(self.variant);
        let priv_exp = sign::expand_priv(&p, &self.bytes)
            .expect("MlDsaPrivateKey bytes are validated on construction");
        let (t1, mut t0) = sign::public_from_private(&p, &priv_exp.rho, &priv_exp.s1, &priv_exp.s2);
        sign::zeroize_polys(&mut t0);
        let pk = encode::pk_encode(&priv_exp.rho, &t1);
        MlDsaPublicKey {
            variant: self.variant,
            bytes: pk,
        }
    }

    /// Sign `message` with context string `ctx` using the pure ML-DSA scheme
    /// (FIPS 204 Algorithm 2 `ML-DSA.Sign`).
    ///
    /// `rnd = Some(_)` is hedged signing; `rnd = None` is deterministic
    /// (`rnd = 0^256`).
    ///
    /// # Errors
    ///
    /// Returns an error if `ctx` is longer than 255 bytes or signing fails.
    #[must_use = "result must be used"]
    pub fn sign(
        &self,
        message: &[u8],
        ctx: &[u8],
        rnd: Option<&[u8; 32]>,
    ) -> CryptoResult<Vec<u8>> {
        let m_prime = sign::encode_pure(message, ctx)?;
        self.sign_prehashed(&m_prime, rnd)
    }

    /// Sign `msg` with context string `ctx` using FIPS 204 §5.2 hedged signing
    /// (drawing 32 bytes of fresh randomness `rnd` from `rng`).
    #[must_use = "result must be used"]
    pub fn sign_hedged(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut impl crate::rng::CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *rnd)?;
        self.sign(msg, ctx, Some(&*rnd))
    }

    /// Sign a FIPS 204 §5.4 HashML-DSA pre-hashed digest `ph` with DER-encoded
    /// hash algorithm OID `oid_der` (`0x06 || len || value`) and context `ctx`:
    /// `M' = 0x01 || len(ctx) || ctx || oid_der || ph`.
    #[must_use = "result must be used"]
    pub fn sign_prehashed_oid(
        &self,
        oid_der: &[u8],
        ph: &[u8],
        ctx: &[u8],
        rnd: Option<&[u8; 32]>,
    ) -> CryptoResult<Vec<u8>> {
        let m_prime = sign::encode_prehashed_oid(oid_der, ph, ctx)?;
        self.sign_prehashed(&m_prime, rnd)
    }

    /// Sign a FIPS 204 §5.4 HashML-DSA pre-hashed digest `ph` in hedged mode,
    /// drawing 32 bytes of fresh randomness from `rng`.
    #[must_use = "result must be used"]
    pub fn sign_prehashed_oid_hedged(
        &self,
        oid_der: &[u8],
        ph: &[u8],
        ctx: &[u8],
        rng: &mut impl crate::rng::CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *rnd)?;
        self.sign_prehashed_oid(oid_der, ph, ctx, Some(&*rnd))
    }

    /// Sign a pre-formed message representative `M'` (FIPS 204 Algorithm 7
    /// `ML-DSA.Sign_internal`). This covers OpenSSL's `message-encoding:0`
    /// (HashML-DSA callers build `M'` themselves).
    #[must_use = "result must be used"]
    pub fn sign_prehashed(&self, m_prime: &[u8], rnd: Option<&[u8; 32]>) -> CryptoResult<Vec<u8>> {
        let p = lookup_params(self.variant);
        let priv_exp = sign::expand_priv(&p, &self.bytes)?;
        let mut rnd = rnd.copied().unwrap_or([0u8; 32]);
        let res = sign::sign_internal(&p, &priv_exp, m_prime, &rnd, false);
        rnd.zeroize();
        res
    }

    /// Sign when the caller already holds the 64-byte message representative μ
    /// (OpenSSL `mu:1` mode): no `tr || M'` hashing is performed.
    #[must_use = "result must be used"]
    pub fn sign_mu(&self, mu: &[u8], rnd: Option<&[u8; 32]>) -> CryptoResult<Vec<u8>> {
        let p = lookup_params(self.variant);
        let priv_exp = sign::expand_priv(&p, &self.bytes)?;
        let mut rnd = rnd.copied().unwrap_or([0u8; 32]);
        let res = sign::sign_internal(&p, &priv_exp, mu, &rnd, true);
        rnd.zeroize();
        res
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use alloc::format;

    #[test]
    fn private_key_debug_is_redacted_and_zeroize_clears_bytes() {
        let seed = [0x3cu8; 32];
        let mut sk = MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa44, &seed).unwrap();
        assert_eq!(
            format!("{sk:?}"),
            "MlDsaPrivateKey { variant: MlDsa44, .. }"
        );

        assert!(!sk.bytes.is_empty());
        sk.zeroize_secrets();
        assert!(sk.bytes.is_empty());
    }

    #[test]
    fn hedged_and_prehashed_oid_sign_verify_roundtrip() {
        struct CounterRng(u64);
        impl crate::rng::CryptoRng for CounterRng {
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
                for b in out.iter_mut() {
                    self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (self.0 >> 33) as u8;
                }
                Ok(())
            }
        }

        let seed = [0x44u8; 32];
        let sk = MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa44, &seed).unwrap();
        let pk = sk.public_key();
        let mut rng = CounterRng(0xfeed_face_1234_5678);

        let sig1 = sk.sign_hedged(b"hedged msg", b"ctx", &mut rng).unwrap();
        let sig2 = sk.sign_hedged(b"hedged msg", b"ctx", &mut rng).unwrap();
        assert_ne!(sig1, sig2, "hedged signatures must randomize");
        pk.verify(b"hedged msg", b"ctx", &sig1).unwrap();
        pk.verify(b"hedged msg", b"ctx", &sig2).unwrap();

        // HashML-DSA with SHA-256 DER OID (2.16.840.1.101.3.4.2.1).
        const SHA256_OID_DER: &[u8] = &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ];
        let ph = crate::hash::sha256::sum256(b"prehashed payload");
        let sig_ph = sk
            .sign_prehashed_oid_hedged(SHA256_OID_DER, &ph, b"ph-ctx", &mut rng)
            .unwrap();
        pk.verify_prehashed_oid(SHA256_OID_DER, &ph, b"ph-ctx", &sig_ph)
            .unwrap();
        assert!(pk
            .verify_prehashed_oid(SHA256_OID_DER, &ph, b"wrong-ctx", &sig_ph)
            .is_err());
        assert!(pk.verify(b"prehashed payload", b"ph-ctx", &sig_ph).is_err());

        // Malformed OID DER encoding is rejected.
        assert!(sk
            .sign_prehashed_oid(&[0x05, 0x01, 0x00], &ph, b"", None)
            .is_err());
        assert!(sk
            .sign_prehashed_oid(&[0x06, 0x05, 0x01], &ph, b"", None)
            .is_err());
    }
}
