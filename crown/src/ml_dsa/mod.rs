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
//! matching OpenSSL's `message-encoding:0` and `mu:1` test modes; FIPS 204
//! HashML-DSA (§5.4, `M' = 0x01 || …`) is left to callers that construct `M'`
//! themselves.
//!
//! # Randomness
//!
//! `rnd: Some(&[u8; 32])` produces a hedged signature; `rnd: None` is the
//! deterministic mode (`rnd = 0^256`) from FIPS 204 Algorithm 2.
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

impl MlDsaPublicKey {
    /// The parameter set this key belongs to.
    pub const fn variant(&self) -> MlDsaVariant {
        self.variant
    }

    /// Borrow the raw FIPS 204 `pkEncode` bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// FIPS 204 `pkEncode` output.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// FIPS 204 `pkDecode` (length-checked).
    pub fn from_bytes(variant: MlDsaVariant, bytes: &[u8]) -> CryptoResult<Self> {
        let p = lookup_params(variant);
        if bytes.len() != p.pk_len {
            return Err(CryptoError::InvalidKeySize {
                expected: "variant public key length",
                actual: bytes.len(),
            });
        }
        // Validate the packing (t1 coefficients fit in 10 bits by construction,
        // but reject a wrong length early).
        encode::pk_decode(bytes, p.k)
            .ok_or(CryptoError::InvalidKey("ml-dsa invalid public key"))?;
        Ok(MlDsaPublicKey {
            variant,
            bytes: bytes.to_vec(),
        })
    }

    /// Verify a pure ML-DSA signature over `message` with context `ctx`
    /// (FIPS 204 Algorithm 3 `ML-DSA.Verify`).
    ///
    /// Returns `Ok(())` when valid, `Err(CryptoError::AuthenticationFailed)`
    /// when verification fails, or another error for malformed inputs (such as
    /// an over-long context string).
    pub fn verify(&self, message: &[u8], ctx: &[u8], sig: &[u8]) -> CryptoResult<()> {
        let m_prime = sign::encode_pure(message, ctx)?;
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

    /// FIPS 204 `skEncode` output.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// FIPS 204 `skDecode` (length and coefficient-range checked).
    pub fn from_bytes(variant: MlDsaVariant, bytes: &[u8]) -> CryptoResult<Self> {
        let p = lookup_params(variant);
        if bytes.len() != p.sk_len {
            return Err(CryptoError::InvalidKeySize {
                expected: "variant private key length",
                actual: bytes.len(),
            });
        }
        sign::expand_priv(&p, bytes)?;
        Ok(MlDsaPrivateKey {
            variant,
            bytes: bytes.to_vec(),
        })
    }

    /// Derive the matching public key (FIPS 204 `pkEncode`).
    pub fn public_key(&self) -> MlDsaPublicKey {
        let p = lookup_params(self.variant);
        let priv_exp = sign::expand_priv(&p, &self.bytes)
            .expect("MlDsaPrivateKey bytes are validated on construction");
        let (t1, _t0) = sign::public_from_private(&p, &priv_exp.rho, &priv_exp.s1, &priv_exp.s2);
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
    pub fn sign(
        &self,
        message: &[u8],
        ctx: &[u8],
        rnd: Option<&[u8; 32]>,
    ) -> CryptoResult<Vec<u8>> {
        let m_prime = sign::encode_pure(message, ctx)?;
        self.sign_prehashed(&m_prime, rnd)
    }

    /// Sign a pre-formed message representative `M'` (FIPS 204 Algorithm 7
    /// `ML-DSA.Sign_internal`). This covers OpenSSL's `message-encoding:0`
    /// (HashML-DSA callers build `M'` themselves).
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
}
