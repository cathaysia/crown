//! RSA (RFC 8017), ported from OpenSSL `crypto/rsa` (`rsa_ossl.c`,
//! `rsa_pkcs1.c`, `rsa_pss.c`, `rsa_oaep.c`, `rsa_gen.c`) on top of the
//! `crate::internal::bn` big-number layer.
//!
//! Supported operations, all software only:
//!
//! * raw encrypt/decrypt (modular exponentiation; the private path uses
//!   the Chinese Remainder Theorem when CRT parameters are present),
//! * PKCS#1 v1.5 and OAEP encryption,
//! * PKCS#1 v1.5 and PSS signatures (PSS salt length is explicit),
//! * key generation (OpenSSL-style: top-two-bits-set primes, trial
//!   division by small primes, 64 Miller-Rabin rounds for <= 2048-bit
//!   primes, FIPS 186-4 |p - q| distance, d = e^-1 mod (p-1)(q-1)).
//!
//! Randomness is injected: every operation that needs fresh bytes takes a
//! [`CryptoRng`] argument, keeping the crate free of a built-in entropy source.

pub mod der;
pub(crate) mod prime;
#[cfg(test)]
mod tests;

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::{Hash, HashUser};
use crate::internal::bn::Bn;
use crate::kdf::HashFactory;
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;
use alloc::vec::Vec;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

fn digest(hash: HashFactory, parts: &[&[u8]]) -> CryptoResult<Vec<u8>> {
    let mut h = hash()?;
    for part in parts {
        h.update(part);
    }
    Ok(h.sum())
}

/// Maximum supported RSA modulus size in bits (prevents resource-exhaustion DoS).
const MAX_RSA_MODULUS_BITS: usize = 16_384;

/// RSA public key: modulus and public exponent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    n: Bn,
    e: Bn,
}

/// RSA private key with optional CRT parameters.
#[derive(Clone)]
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    d: Bn,
    p: Option<Bn>,
    q: Option<Bn>,
    dp: Option<Bn>,
    dq: Option<Bn>,
    qinv: Option<Bn>,
}

impl core::hash::Hash for RsaPublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.n.to_be_bytes().hash(state);
        self.e.to_be_bytes().hash(state);
    }
}

impl core::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl PartialEq for RsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        if self.public != other.public {
            return false;
        }
        fn ct_bn_eq(a: &Bn, b: &Bn) -> Choice {
            let n = a.limbs.len().max(b.limbs.len());
            let mut eq = Choice::from(1u8);
            for i in 0..n {
                let av = a.limbs.get(i).copied().unwrap_or(0);
                let bv = b.limbs.get(i).copied().unwrap_or(0);
                eq &= av.ct_eq(&bv);
            }
            eq
        }
        fn ct_opt_bn_eq(a: &Option<Bn>, b: &Option<Bn>) -> Choice {
            match (a, b) {
                (Some(x), Some(y)) => ct_bn_eq(x, y),
                (None, None) => Choice::from(1u8),
                _ => Choice::from(0u8),
            }
        }
        let eq = ct_bn_eq(&self.d, &other.d)
            & ct_opt_bn_eq(&self.p, &other.p)
            & ct_opt_bn_eq(&self.q, &other.q)
            & ct_opt_bn_eq(&self.dp, &other.dp)
            & ct_opt_bn_eq(&self.dq, &other.dq)
            & ct_opt_bn_eq(&self.qinv, &other.qinv);
        bool::from(eq)
    }
}

impl Eq for RsaPrivateKey {}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        self.d.zeroize();
        if let Some(p) = self.p.as_mut() {
            p.zeroize();
        }
        if let Some(q) = self.q.as_mut() {
            q.zeroize();
        }
        if let Some(dp) = self.dp.as_mut() {
            dp.zeroize();
        }
        if let Some(dq) = self.dq.as_mut() {
            dq.zeroize();
        }
        if let Some(qinv) = self.qinv.as_mut() {
            qinv.zeroize();
        }
    }
}

impl zeroize::ZeroizeOnDrop for RsaPrivateKey {}

impl RsaPublicKey {
    /// Build from big-endian component bytes.
    pub fn from_components(n: &[u8], e: &[u8]) -> CryptoResult<Self> {
        let n = Bn::from_be_bytes(n);
        let e = Bn::from_be_bytes(e);
        if n.is_zero() || e.is_zero() {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::ZeroKey));
        }
        if !n.is_odd() || n.is_one() {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidModulus,
            ));
        }
        if n.bit_len() > MAX_RSA_MODULUS_BITS {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidModulus,
            ));
        }
        if !e.is_odd() {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidExponent,
            ));
        }
        if e.bit_len() > MAX_RSA_MODULUS_BITS {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidExponent,
            ));
        }
        // Reject e < 3 for all non-degenerate moduli (n >= 4).
        if e.lt(&Bn::from_u64(3)) && !n.lt(&Bn::from_u64(4)) {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidExponent,
            ));
        }
        Ok(RsaPublicKey { n, e })
    }

    /// The modulus size in bytes.
    pub fn size(&self) -> usize {
        self.n.byte_len()
    }

    /// The modulus size in bits.
    pub fn bit_len(&self) -> usize {
        self.n.bit_len()
    }

    /// Returns the modulus `n` as big-endian bytes.
    pub fn n(&self) -> Vec<u8> {
        self.n.to_be_bytes()
    }

    /// Returns the public exponent `e` as big-endian bytes.
    pub fn e(&self) -> Vec<u8> {
        self.e.to_be_bytes()
    }

    /// Raw RSA primitive: `m^e mod n`. `m` is big-endian and must be
    /// shorter than the modulus.
    ///
    /// # Security
    ///
    /// This is textbook RSA. It is not IND-CCA2 and must not be used to
    /// encrypt messages directly. Prefer [`Self::encrypt_oaep`].
    ///
    /// # Errors
    ///
    /// Returns an error if `m` is not strictly less than the modulus.
    pub fn encrypt_raw(&self, m: &[u8]) -> CryptoResult<Vec<u8>> {
        let m_bn = Bn::from_be_bytes(m);
        if !m_bn.lt(&self.n) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange,
            ));
        }
        let c = m_bn.mod_pow(&self.e, &self.n)?;
        c.to_be_bytes_padded(self.size())
    }

    /// PKCS#1 v1.5 encryption (EME-PKCS1-v1_5).
    ///
    /// # Security
    ///
    /// PKCS#1 v1.5 encryption is padding-oracle fragile. Prefer
    /// [`Self::encrypt_oaep`] for new protocols.
    ///
    /// # Errors
    ///
    /// Returns an error if `msg` is too long for the modulus or the RNG fails.
    pub fn encrypt_pkcs1v15(&self, rng: &mut impl CryptoRng, msg: &[u8]) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(eme_pkcs1_encode(rng, msg, self.size())?);
        self.encrypt_raw(&em)
    }

    /// OAEP encryption (EME-OAEP with the given hash and empty label).
    ///
    /// # Errors
    ///
    /// Returns an error if `msg` does not fit, the RNG fails, or exponentiation fails.
    pub fn encrypt_oaep(
        &self,
        hash: HashFactory,
        rng: &mut impl CryptoRng,
        msg: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        self.encrypt_oaep_with_label(hash, rng, msg, &[])
    }

    /// OAEP encryption (EME-OAEP) with an explicit `label` (RFC 8017 §7.1.1).
    ///
    /// An empty `label` matches [`Self::encrypt_oaep`].
    ///
    /// # Errors
    ///
    /// Returns an error if `msg` does not fit, the RNG fails, or exponentiation fails.
    pub fn encrypt_oaep_with_label(
        &self,
        hash: HashFactory,
        rng: &mut impl CryptoRng,
        msg: &[u8],
        label: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(eme_oaep_encode(hash, rng, msg, self.size(), label)?);
        self.encrypt_raw(&em)
    }

    /// Verify a PKCS#1 v1.5 signature over `msg`.
    ///
    /// # Errors
    ///
    /// Returns `Ok(())` on success, `Err(CryptoError::AuthenticationFailed)` on
    /// signature mismatch, invalid length, or invalid padding, and propagates
    /// digest/parameter errors otherwise.
    pub fn verify_pkcs1v15(&self, hash: HashFactory, msg: &[u8], sig: &[u8]) -> CryptoResult<()> {
        let expected = emsa_pkcs1_encode(hash, msg, self.size())?;
        let em = self.recover(sig)?;
        if constant_time_eq(&em, &expected) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }

    /// Verify a PSS signature over `msg` with the given salt length.
    ///
    /// # Errors
    ///
    /// Returns `Ok(())` on success, `Err(CryptoError::AuthenticationFailed)` on
    /// signature mismatch, invalid length, invalid padding, or invalid salt,
    /// and propagates digest/parameter errors otherwise.
    pub fn verify_pss(
        &self,
        hash: HashFactory,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> CryptoResult<()> {
        let mut h = hash()?;
        h.update(msg);
        let m_hash = h.sum();
        let em = self.recover(sig)?;
        let em_bits = self.n.bit_len() - 1;
        let em_len = em_bits.div_ceil(8);
        let em_slice = if em.len() == em_len + 1 {
            if em[0] != 0 {
                return Err(CryptoError::AuthenticationFailed);
            }
            &em[1..]
        } else {
            &em
        };
        emsa_pss_verify(hash, &m_hash, em_slice, em_bits, salt_len)
    }

    /// Apply the public exponent to `sig` and left-pad to the modulus
    /// size.
    fn recover(&self, sig: &[u8]) -> CryptoResult<Vec<u8>> {
        if sig.len() != self.size() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let s_bn = Bn::from_be_bytes(sig);
        if !s_bn.lt(&self.n) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let m = s_bn.mod_pow(&self.e, &self.n)?;
        m.to_be_bytes_padded(self.size())
    }
}

impl RsaPrivateKey {
    /// Build from big-endian component bytes. CRT parameters (`p`, `q`,
    /// `dmp1`, `dmq1`, `iqmp`) are optional; without them the private
    /// operation uses `d` directly.
    #[allow(clippy::too_many_arguments)]
    pub fn from_components(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        p: Option<&[u8]>,
        q: Option<&[u8]>,
        dp: Option<&[u8]>,
        dq: Option<&[u8]>,
        qinv: Option<&[u8]>,
    ) -> CryptoResult<Self> {
        let public = RsaPublicKey::from_components(n, e)?;
        let d = Bn::from_be_bytes(d);
        if d.is_zero() {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::ZeroKey));
        }
        // `d` is a secret exponent modulo `n` (or `lambda(n)`). A value that
        // does not fit in `n` is not a valid PKCS#1 private exponent and would
        // also make fixed-width blinding serialization fail open.
        if d.bit_len() > public.n.bit_len() || !d.lt(&public.n) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let crt_in = [p, q, dp, dq, qinv];
        let crt_count = crt_in.iter().filter(|part| part.is_some()).count();
        if crt_count != 0 && crt_count != 5 {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::InvalidCrt));
        }
        let opt = |v: Option<&[u8]>| v.map(Bn::from_be_bytes);
        let p = opt(p);
        let q = opt(q);
        let dp = opt(dp);
        let dq = opt(dq);
        let qinv = opt(qinv);
        if let (Some(p), Some(q), Some(dp), Some(dq), Some(qinv)) = (&p, &q, &dp, &dq, &qinv) {
            let n_bits = public.n.bit_len();
            if p.bit_len() > n_bits
                || q.bit_len() > n_bits
                || dp.bit_len() > n_bits
                || dq.bit_len() > n_bits
                || qinv.bit_len() > n_bits
            {
                return Err(CryptoError::InvalidKey(crate::error::KeyError::InvalidCrt));
            }
            // Both primes are odd and strictly greater than 1. `p < q` is
            // allowed (CRT recombination reduces `m2 mod p` in constant time).
            if !p.is_odd() || p.is_zero() || p.is_one() || !q.is_odd() || q.is_zero() || q.is_one()
            {
                return Err(CryptoError::InvalidKey(crate::error::KeyError::InvalidCrt));
            }
            if p.mul(q) != public.n {
                return Err(CryptoError::InvalidKey(
                    crate::error::KeyError::InvalidModulus,
                ));
            }
            if !dp.lt(p) || !dq.lt(q) || !qinv.lt(p) {
                return Err(CryptoError::InvalidKey(crate::error::KeyError::InvalidCrt));
            }
        }
        Ok(RsaPrivateKey {
            public,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
        })
    }

    /// Borrows the corresponding [`RsaPublicKey`].
    pub fn public(&self) -> &RsaPublicKey {
        &self.public
    }

    /// Borrows the corresponding [`RsaPublicKey`].
    ///
    /// Alias of [`Self::public`] so RSA matches the `public_key` naming used
    /// by the other asymmetric modules.
    #[must_use]
    pub fn public_key(&self) -> &RsaPublicKey {
        self.public()
    }

    /// Generate a `bits`-bit key pair with public exponent `e`
    /// (OpenSSL-style prime generation; see `prime`).
    pub fn generate(bits: usize, e: u64, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        if !(512..=MAX_RSA_MODULUS_BITS).contains(&bits) || !bits.is_multiple_of(2) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        if e < 3 || e.is_multiple_of(2) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange,
            ));
        }

        let half = bits / 2;
        let e_bn = Bn::from_u64(e);

        // FIPS 186-4 B.3.3: |p - q| > 2^(nlen/2 - 100) and d > 2^(nlen/2).
        // `bit_len(diff) > half - 100` is the strict distance check; a short
        // private exponent restarts prime generation.
        loop {
            let p = Zeroizing::new(prime::generate_prime(half, e, rng)?);
            let q = loop {
                let q = Zeroizing::new(prime::generate_prime(half, e, rng)?);
                let (lo, hi) = if p.lt(&q) { (&*p, &*q) } else { (&*q, &*p) };
                let diff = Zeroizing::new(hi.sub(lo)?);
                if diff.bit_len() > half - 100 {
                    break q;
                }
            };

            // Keep p > q like OpenSSL's key generator.
            let (mut p, mut q) = if p.lt(&q) { (q, p) } else { (p, q) };

            let n = p.mul(&q);
            let p1 = Zeroizing::new(p.sub(&Bn::one())?);
            let q1 = Zeroizing::new(q.sub(&Bn::one())?);
            let phi = Zeroizing::new(p1.mul(&q1));
            let mut d = Zeroizing::new(e_bn.mod_inverse(&phi)?);
            if d.bit_len() <= bits / 2 {
                continue;
            }
            let mut dp = Zeroizing::new(d.modulus(&p1));
            let mut dq = Zeroizing::new(d.modulus(&q1));
            let mut qinv = Zeroizing::new(q.mod_inverse(&p)?);

            return Ok(RsaPrivateKey {
                public: RsaPublicKey { n, e: e_bn },
                d: core::mem::replace(&mut *d, Bn::zero()),
                p: Some(core::mem::replace(&mut *p, Bn::zero())),
                q: Some(core::mem::replace(&mut *q, Bn::zero())),
                dp: Some(core::mem::replace(&mut *dp, Bn::zero())),
                dq: Some(core::mem::replace(&mut *dq, Bn::zero())),
                qinv: Some(core::mem::replace(&mut *qinv, Bn::zero())),
            });
        }
    }

    /// Derive an invertible blinding factor `(r, r^-1 mod n)` with `1 < r < n`.
    /// Uses `rng` when provided; otherwise derives deterministic blinding bytes
    /// via HMAC-SHA256 keyed with private key material over domain separator
    /// and ciphertext. Returns `Ok(None)` for degenerate tiny moduli (`n <= 3`).
    fn derive_blinding_factor(
        &self,
        c: &[u8],
        rng: Option<&mut dyn CryptoRng>,
    ) -> CryptoResult<Option<(Zeroizing<Bn>, Zeroizing<Bn>)>> {
        if self.public.n.lt(&Bn::from_u64(4)) {
            return Ok(None);
        }
        let k = self.public.size();

        if let Some(r_gen) = rng {
            const RNG_ATTEMPTS: u32 = 64;
            let mut buf = Zeroizing::new(alloc::vec![0u8; k]);
            for _ in 0..RNG_ATTEMPTS {
                r_gen.try_fill_bytes(&mut buf)?;
                let r = Zeroizing::new(Bn::from_be_bytes(&buf).modulus(&self.public.n));
                if !r.is_zero() && !r.is_one() {
                    if let Ok(r_inv) = r.mod_inverse(&self.public.n) {
                        return Ok(Some((r, Zeroizing::new(r_inv))));
                    }
                }
            }
        }

        // Deterministic blinding via HMAC-SHA256 keyed with private key material.
        const DOMAIN: &[u8] = b"crown-rsa-blind-v1";
        const MAX_ATTEMPTS: u32 = 256;
        // Fixed-width serialization: `to_be_bytes()` drops leading zero limbs
        // and would leak how small `d` is. `k` is the public modulus length,
        // and `d < n` guarantees the exponent fits.
        let d_bytes = Zeroizing::new(self.d.to_be_bytes_padded_ct(k)?);
        let mut mac = crate::mac::hmac::new(crate::hash::sha256::new256, &d_bytes);
        let mut buf = Zeroizing::new(alloc::vec![0u8; k]);

        for attempt in 0u32..MAX_ATTEMPTS {
            let mut off = 0usize;
            let mut block_idx = 0u32;
            while off < k {
                if attempt > 0 || block_idx > 0 {
                    mac.reset();
                }
                mac.update(DOMAIN);
                mac.update(&attempt.to_be_bytes());
                mac.update(&block_idx.to_be_bytes());
                mac.update(c);
                let mut tag = Hash::sum(&mut mac);
                let take = core::cmp::min(tag.len(), k - off);
                buf[off..off + take].copy_from_slice(&tag[..take]);
                tag.zeroize();
                off += take;
                block_idx += 1;
            }
            let r = Zeroizing::new(Bn::from_be_bytes(&buf).modulus(&self.public.n));
            if !r.is_zero() && !r.is_one() {
                if let Ok(r_inv) = r.mod_inverse(&self.public.n) {
                    return Ok(Some((r, Zeroizing::new(r_inv))));
                }
            }
        }

        Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidValue,
        ))
    }

    /// CRT modular exponentiation using constant-time Montgomery arithmetic,
    /// constant-time modular subtraction (`m1 - m2 mod p`), and fixed-width
    /// constant-time recombination (`m2 + h * q`).
    fn crt_mod_pow(
        c_work: &Bn,
        p: &Bn,
        q: &Bn,
        dp: &Bn,
        dq: &Bn,
        qinv: &Bn,
    ) -> CryptoResult<Zeroizing<Bn>> {
        let m1 = Zeroizing::new(c_work.mod_pow_odd_consttime(dp, p)?);
        let m2 = Zeroizing::new(c_work.mod_pow_odd_consttime(dq, q)?);

        // Reduce m2 mod p in constant time so both operands are in [0, p) even
        // when p < q.
        let m2_mod_p = Zeroizing::new(m2.mod_mul_odd_consttime(&Bn::one(), p)?);
        let diff = Zeroizing::new(m1.sub_mod_consttime(&m2_mod_p, p));
        let h = Zeroizing::new(qinv.mod_mul_odd_consttime(&diff, p)?);
        let out_limbs = p.limbs.len() + q.limbs.len();
        Ok(Zeroizing::new(Bn::mul_add_consttime(&h, q, &m2, out_limbs)))
    }

    /// Raw RSA private primitive with multiplicative blinding and pre-unblinding
    /// Bellcore CRT fault verification.
    fn decrypt_raw_with_blinding(
        &self,
        c: &[u8],
        rng: Option<&mut dyn CryptoRng>,
    ) -> CryptoResult<Vec<u8>> {
        let k = self.public.size();
        if c.len() != k {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        let c_bn = Bn::from_be_bytes(c);
        if !c_bn.lt(&self.public.n) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange,
            ));
        }

        let (c_work, r_inv) = match self.derive_blinding_factor(c, rng)? {
            Some((r, r_inv)) => {
                let r_e = Zeroizing::new(r.mod_pow(&self.public.e, &self.public.n)?);
                let c_blind = Zeroizing::new(c_bn.mod_mul_odd_consttime(&r_e, &self.public.n)?);
                (c_blind, Some(r_inv))
            }
            None => (Zeroizing::new(c_bn.clone()), None),
        };

        let (used_crt, mut m_blind) = match (&self.p, &self.q, &self.dp, &self.dq, &self.qinv) {
            (Some(p), Some(q), Some(dp), Some(dq), Some(qinv)) => {
                (true, Self::crt_mod_pow(&c_work, p, q, dp, dq, qinv)?)
            }
            _ => (
                false,
                Zeroizing::new(c_work.mod_pow_odd_consttime(&self.d, &self.public.n)?),
            ),
        };

        // Bellcore CRT fault check BEFORE unblinding: verify
        // `m_blind^e == c_work (mod n)`. Checking the blinded intermediate
        // prevents variable-time public `mod_pow` from observing the unblinded
        // plaintext (mitigating Marvin / Bleichenbacher timing side channels).
        // On mismatch, fall back to blinded direct exponentiation with `d` and
        // re-verify before unblinding.
        if used_crt {
            let c_work_bytes = Zeroizing::new(c_work.to_be_bytes_padded_ct(k)?);
            let check = Zeroizing::new(m_blind.mod_pow(&self.public.e, &self.public.n)?);
            let check_bytes = Zeroizing::new(check.to_be_bytes_padded_ct(k)?);
            if !constant_time_eq(&check_bytes, &c_work_bytes) {
                let fb_blind =
                    Zeroizing::new(c_work.mod_pow_odd_consttime(&self.d, &self.public.n)?);
                let fb_check = Zeroizing::new(fb_blind.mod_pow(&self.public.e, &self.public.n)?);
                let fb_check_bytes = Zeroizing::new(fb_check.to_be_bytes_padded_ct(k)?);
                if !constant_time_eq(&fb_check_bytes, &c_work_bytes) {
                    return Err(CryptoError::DecryptionFailed);
                }
                m_blind = fb_blind;
            }
        }

        match &r_inv {
            Some(inv) => m_blind.mod_mul_odd_consttime_be_bytes(inv, &self.public.n, k),
            None => m_blind.to_be_bytes_padded_ct(k),
        }
    }

    /// Raw RSA private primitive. Uses CRT with blinding and Bellcore fault
    /// verification when the factors are present, otherwise `d`.
    ///
    /// # Security
    ///
    /// This is textbook RSA decryption. Do not use it on attacker-controlled
    /// ciphertexts. Prefer [`Self::decrypt_oaep`] or, for PKCS#1 v1.5 session
    /// keys, [`Self::decrypt_pkcs1v15_session_key`].
    ///
    /// # Errors
    ///
    /// Returns an error if `c` is the wrong length or not strictly less than the modulus.
    pub fn decrypt_raw(&self, c: &[u8]) -> CryptoResult<Vec<u8>> {
        self.decrypt_raw_with_blinding(c, None)
    }

    /// Raw RSA private primitive with fresh randomized blinding from `rng`.
    pub fn decrypt_raw_blinded(&self, c: &[u8], rng: &mut impl CryptoRng) -> CryptoResult<Vec<u8>> {
        self.decrypt_raw_with_blinding(c, Some(rng))
    }

    /// PKCS#1 v1.5 decryption.
    ///
    /// # Security
    ///
    /// This API returns a distinct error on padding failure and is therefore
    /// not safe against padding oracles. For session keys, use
    /// [`Self::decrypt_pkcs1v15_session_key`], which applies implicit rejection.
    /// Prefer [`Self::decrypt_oaep`] for new protocols.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::DecryptionFailed`]
    /// when the padding is invalid.
    pub fn decrypt_pkcs1v15(&self, ct: &[u8]) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(self.decrypt_raw_with_blinding(ct, None)?);
        eme_pkcs1_decode(&em)
    }

    /// PKCS#1 v1.5 decryption with fresh randomized blinding from `rng`.
    pub fn decrypt_pkcs1v15_blinded(
        &self,
        ct: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(self.decrypt_raw_with_blinding(ct, Some(rng))?);
        eme_pkcs1_decode(&em)
    }

    /// Constant-time implicit-rejection PKCS#1 v1.5 session-key decryption
    /// (modeled after Go's `crypto/rsa.DecryptPKCS1v15SessionKey`).
    ///
    /// The caller must pre-populate `key` with a uniformly random fallback
    /// session key of the exact expected length. If `ciphertext` decrypts to a
    /// validly padded PKCS#1 v1.5 block whose payload length equals `key.len()`,
    /// the decrypted key is copied into `key` in constant time; otherwise `key`
    /// is left unchanged and `Ok(())` is returned without leaking padding
    /// validity via error return, branching, or allocation.
    ///
    /// Returns an error only for public input validation failures (invalid key
    /// buffer length for the modulus size, wrong ciphertext length, or
    /// ciphertext out of range).
    pub fn decrypt_pkcs1v15_session_key(
        &self,
        ciphertext: &[u8],
        key: &mut [u8],
    ) -> CryptoResult<()> {
        self.decrypt_pkcs1v15_session_key_inner(ciphertext, key, None)
    }

    /// Constant-time implicit-rejection PKCS#1 v1.5 session-key decryption
    /// with fresh randomized blinding from `rng`.
    pub fn decrypt_pkcs1v15_session_key_blinded(
        &self,
        ciphertext: &[u8],
        key: &mut [u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<()> {
        self.decrypt_pkcs1v15_session_key_inner(ciphertext, key, Some(rng))
    }

    fn decrypt_pkcs1v15_session_key_inner(
        &self,
        ciphertext: &[u8],
        key: &mut [u8],
        rng: Option<&mut dyn CryptoRng>,
    ) -> CryptoResult<()> {
        let k = self.public.size();
        let max_len = k.checked_sub(11).ok_or(CryptoError::InvalidParameter(
            crate::error::ParameterError::OutOfRange,
        ))?;
        if key.len() > max_len {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }

        let em = Zeroizing::new(self.decrypt_raw_with_blinding(ciphertext, rng)?);
        let sep_pos = k - key.len() - 1;
        let mut valid = em[0].ct_eq(&0x00) & em[1].ct_eq(&0x02) & em[sep_pos].ct_eq(&0x00);
        for &b in &em[2..sep_pos] {
            valid &= !b.ct_eq(&0x00);
        }
        let plaintext = &em[sep_pos + 1..];
        for (dst, &src) in key.iter_mut().zip(plaintext.iter()) {
            *dst = u8::conditional_select(dst, &src, valid);
        }
        Ok(())
    }

    /// OAEP decryption with the given hash and empty label.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext length, padding, or label hash does not match.
    pub fn decrypt_oaep(&self, hash: HashFactory, ct: &[u8]) -> CryptoResult<Vec<u8>> {
        self.decrypt_oaep_with_label(hash, ct, &[])
    }

    /// OAEP decryption with an explicit `label` (RFC 8017 §7.1.2).
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext length, padding, or label hash does not match.
    pub fn decrypt_oaep_with_label(
        &self,
        hash: HashFactory,
        ct: &[u8],
        label: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(self.decrypt_raw_with_blinding(ct, None)?);
        eme_oaep_decode(hash, &em, label)
    }

    /// OAEP decryption with the given hash, empty label, and fresh randomized
    /// blinding from `rng`.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext length, padding, or label hash does not match.
    pub fn decrypt_oaep_blinded(
        &self,
        hash: HashFactory,
        ct: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        self.decrypt_oaep_with_label_blinded(hash, ct, &[], rng)
    }

    /// OAEP decryption with an explicit `label` and fresh randomized blinding.
    ///
    /// # Errors
    ///
    /// Returns an error if the ciphertext length, padding, or label hash does not match.
    pub fn decrypt_oaep_with_label_blinded(
        &self,
        hash: HashFactory,
        ct: &[u8],
        label: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(self.decrypt_raw_with_blinding(ct, Some(rng))?);
        eme_oaep_decode(hash, &em, label)
    }

    /// PKCS#1 v1.5 signature over `msg` (EMSA-PKCS1-v1_5).
    ///
    /// # Errors
    ///
    /// Returns an error if the encoded digest does not fit the modulus or
    /// exponentiation fails.
    #[must_use = "result must be used"]
    pub fn sign_pkcs1v15(&self, hash: HashFactory, msg: &[u8]) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(emsa_pkcs1_encode(hash, msg, self.public.size())?);
        self.decrypt_raw_with_blinding(&em, None)
    }

    /// PKCS#1 v1.5 signature over `msg` with fresh randomized blinding from
    /// `rng`.
    ///
    /// # Errors
    ///
    /// Returns an error if the encoded digest does not fit the modulus, the RNG
    /// fails, or exponentiation fails.
    #[must_use = "result must be used"]
    pub fn sign_pkcs1v15_blinded(
        &self,
        hash: HashFactory,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(emsa_pkcs1_encode(hash, msg, self.public.size())?);
        self.decrypt_raw_with_blinding(&em, Some(rng))
    }

    /// PSS signature over `msg` with the given salt length.
    ///
    /// # Errors
    ///
    /// Returns an error if the message, salt, or digest does not fit, the RNG
    /// fails, or exponentiation fails.
    #[must_use = "result must be used"]
    pub fn sign_pss(
        &self,
        hash: HashFactory,
        msg: &[u8],
        salt_len: usize,
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let em_bits = self.public.n.bit_len() - 1;
        let mut em = Zeroizing::new(emsa_pss_encode(hash, msg, em_bits, salt_len, rng)?);
        let k = self.public.size();
        if em.len() < k {
            let mut padded = Zeroizing::new(alloc::vec![0u8; k]);
            padded[k - em.len()..].copy_from_slice(&em);
            em = padded;
        }
        self.decrypt_raw_with_blinding(&em, Some(rng))
    }
}

// MGF1 and the PKCS#1 padding encodings (rsa_pkcs1.c / rsa_pss.c /
// rsa_oaep.c).

/// MGF1 mask generation (RFC 8017 appendix B.2.1).
fn mgf1(hash: HashFactory, seed: &[u8], mask_len: usize) -> CryptoResult<Vec<u8>> {
    let h_len = hash()?.size();
    let mut out = Vec::with_capacity(mask_len);
    let mut counter = 0u32;
    while out.len() < mask_len {
        let c = counter.to_be_bytes();
        let block = Zeroizing::new(digest(hash, &[seed, &c])?);
        let take = core::cmp::min(h_len, mask_len - out.len());
        out.extend_from_slice(&block[..take]);
        counter += 1;
    }
    Ok(out)
}

/// EME-PKCS1-v1_5 encoding: `00 02 || PS || 00 || msg` with at least 8
/// nonzero padding bytes drawn from the RNG.
fn eme_pkcs1_encode(rng: &mut impl CryptoRng, msg: &[u8], k: usize) -> CryptoResult<Vec<u8>> {
    let max_msg = k.checked_sub(11).ok_or(CryptoError::InvalidParameter(
        crate::error::ParameterError::OutOfRange,
    ))?;
    if msg.len() > max_msg {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidLength,
        ));
    }
    let mut em = alloc::vec![0u8; k];
    em[0] = 0x00;
    em[1] = 0x02;
    let ps_len = k - msg.len() - 3;
    // Nonzero padding bytes: redraw zeros (loop counts leak nothing about
    // the message, and the padding is fresh randomness).
    for byte in &mut em[2..2 + ps_len] {
        loop {
            rng.try_fill_bytes(core::slice::from_mut(byte))?;
            if *byte != 0 {
                break;
            }
        }
    }
    em[2 + ps_len] = 0x00;
    em[3 + ps_len..].copy_from_slice(msg);
    Ok(em)
}

/// EME-PKCS1-v1_5 decoding with constant-time structural checks to mitigate
/// Bleichenbacher / Marvin padding-oracle side channels.
fn eme_pkcs1_decode(em: &[u8]) -> CryptoResult<Vec<u8>> {
    if em.len() < 11 || em.len() > u32::MAX as usize {
        return Err(CryptoError::DecryptionFailed);
    }

    let first_byte_ok = em[0].ct_eq(&0x00);
    let second_byte_ok = em[1].ct_eq(&0x02);

    let mut found_zero = Choice::from(0u8);
    let mut zero_idx = 0u32;
    for (i, &b) in em.iter().enumerate().skip(2) {
        let is_zero = b.ct_eq(&0x00);
        zero_idx = u32::conditional_select(&zero_idx, &(i as u32), is_zero & !found_zero);
        found_zero |= is_zero;
    }

    // At least 8 non-zero PS bytes at indices 2..10 means the first 0x00
    // separator must occur at index >= 10.
    let ps_len_ok = !zero_idx.ct_lt(&10u32);
    let valid = first_byte_ok & second_byte_ok & found_zero & ps_len_ok;
    if !bool::from(valid) {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok(em[(zero_idx as usize) + 1..].to_vec())
}

/// DigestInfo prefixes for the digests usable with PKCS#1 v1.5
/// signatures, keyed by [`EvpHashId`] (RFC 8017 section 9.2 note 1).
/// Beyond the original md5/sha1/sha2 table this accepts the SHA-2
/// truncations, SHA-3, SM3 and RIPEMD-160 entries the OpenSSL default
/// provider registers as RSA signature digests. MD5-SHA1 is signed raw
/// (no DigestInfo wrapper, `None`).
fn digestinfo_prefix(
    alg: Option<crate::envelope::EvpHashId>,
) -> CryptoResult<Option<&'static [u8]>> {
    use crate::envelope::EvpHashId;

    match alg {
        #[cfg(feature = "legacy")]
        Some(EvpHashId::Md2) => Ok(Some(&[
            0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x02,
            0x05, 0x00, 0x04, 0x10,
        ])),
        #[cfg(feature = "legacy")]
        Some(EvpHashId::Md4) => Ok(Some(&[
            0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x04,
            0x05, 0x00, 0x04, 0x10,
        ])),
        #[cfg(feature = "legacy")]
        Some(EvpHashId::Md5) => Ok(Some(&[
            0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
            0x05, 0x00, 0x04, 0x10,
        ])),
        #[cfg(feature = "legacy")]
        Some(EvpHashId::Md5Sha1) => Ok(None),
        Some(EvpHashId::Sha1) => Ok(Some(&[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ])),
        Some(EvpHashId::Ripemd160) => Ok(Some(&[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00, 0x04,
            0x14,
        ])),
        Some(EvpHashId::Sha224) => Ok(Some(&[
            0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x04, 0x05, 0x00, 0x04, 0x1c,
        ])),
        Some(EvpHashId::Sha256) => Ok(Some(&[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ])),
        Some(EvpHashId::Sha384) => Ok(Some(&[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ])),
        Some(EvpHashId::Sha512) => Ok(Some(&[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ])),
        Some(EvpHashId::Sha512_224) => Ok(Some(&[
            0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x05, 0x05, 0x00, 0x04, 0x1c,
        ])),
        Some(EvpHashId::Sha512_256) => Ok(Some(&[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x06, 0x05, 0x00, 0x04, 0x20,
        ])),
        Some(EvpHashId::Sha3_224) => Ok(Some(&[
            0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x07, 0x05, 0x00, 0x04, 0x1c,
        ])),
        Some(EvpHashId::Sha3_256) => Ok(Some(&[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x08, 0x05, 0x00, 0x04, 0x20,
        ])),
        Some(EvpHashId::Sha3_384) => Ok(Some(&[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x09, 0x05, 0x00, 0x04, 0x30,
        ])),
        Some(EvpHashId::Sha3_512) => Ok(Some(&[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x0a, 0x05, 0x00, 0x04, 0x40,
        ])),
        // SM3: OpenSSL's `rsa_sign.c` comment says OID 1.2.156.10197.1.401
        // but encodes 1.2.156.10197.1.504 (sm3WithRSAEncryption). We follow
        // the actual encoding so RSA-SM3 signatures interop with OpenSSL.
        Some(EvpHashId::Sm3) => Ok(Some(&[
            0x30, 0x30, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x78,
            0x05, 0x00, 0x04, 0x20,
        ])),
        _ => Err(CryptoError::UnsupportedOperation("rsa: unsupported digest")),
    }
}

/// EMSA-PKCS1-v1_5 encoding (RFC 8017 section 9.2). MD5-SHA1 is special:
/// the signed value is the raw 36-byte digest without a DigestInfo wrapper
/// (matching OpenSSL's `RSA-MD5-SHA1`).
fn emsa_pkcs1_encode(hash: HashFactory, msg: &[u8], em_len: usize) -> CryptoResult<Vec<u8>> {
    let mut h = hash()?;
    let alg = h.algorithm_id();
    h.update(msg);
    let digest = h.sum();

    let prefix = digestinfo_prefix(alg)?;
    let t_len = prefix.map_or(0, |p| p.len()) + digest.len();
    let min_len = t_len.checked_add(11).ok_or(CryptoError::InvalidParameter(
        crate::error::ParameterError::InvalidLength,
    ))?;
    if em_len < min_len {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidLength,
        ));
    }

    let mut em = alloc::vec![0u8; em_len];
    em[0] = 0x00;
    em[1] = 0x01;
    for b in &mut em[2..em_len - t_len - 1] {
        *b = 0xff;
    }
    em[em_len - t_len - 1] = 0x00;
    if let Some(prefix) = prefix {
        em[em_len - t_len..em_len - digest.len()].copy_from_slice(prefix);
    }
    em[em_len - digest.len()..].copy_from_slice(&digest);
    Ok(em)
}

/// EMSA-PSS encoding (RFC 8017 section 9.1.1) with empty trailer label.
fn emsa_pss_encode(
    hash: HashFactory,
    msg: &[u8],
    em_bits: usize,
    salt_len: usize,
    rng: &mut impl CryptoRng,
) -> CryptoResult<Vec<u8>> {
    let mut h = hash()?;
    h.update(msg);
    let m_hash = h.sum();
    let h_len = m_hash.len();
    let em_len = em_bits.div_ceil(8);
    let min_len = h_len
        .checked_add(salt_len)
        .and_then(|v| v.checked_add(2))
        .ok_or(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidSalt,
        ))?;
    if em_len < min_len {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidSalt,
        ));
    }

    let mut salt = Zeroizing::new(alloc::vec![0u8; salt_len]);
    rng.try_fill_bytes(&mut salt)?;

    // M' = 0x00 * 8 || mHash || salt
    let m_prime_hash = {
        let zeros = [0u8; 8];
        digest(hash, &[&zeros, &m_hash, &salt])?
    };

    // Capacity covers the whole EM so `db` can be moved into `em` without
    // a reallocating copy.
    let mut db = Vec::with_capacity(em_len);
    db.resize(em_len - h_len - 1, 0);
    let db_len = db.len();
    db[db_len - salt_len - 1] = 0x01;
    db[db_len - salt_len..].copy_from_slice(&salt);
    let db_mask = Zeroizing::new(mgf1(hash, &m_prime_hash, db.len())?);
    for (b, m) in db.iter_mut().zip(db_mask.iter()) {
        *b ^= m;
    }

    // Clear the leftmost 8*emLen - emBits bits.
    let top_bits = 8 * em_len - em_bits;
    if top_bits > 0 {
        db[0] &= 0xff >> top_bits;
    }

    let mut em = db;
    em.extend_from_slice(&m_prime_hash);
    em.push(0xbc);
    Ok(em)
}

/// EMSA-PSS verification (RFC 8017 section 9.1.2).
fn emsa_pss_verify(
    hash: HashFactory,
    m_hash: &[u8],
    em: &[u8],
    em_bits: usize,
    salt_len: usize,
) -> CryptoResult<()> {
    let h_len = m_hash.len();
    let em_len = em_bits.div_ceil(8);
    let min_len = h_len.checked_add(salt_len).and_then(|v| v.checked_add(2));
    if min_len.is_none_or(|min| em_len < min) || em.len() != em_len || em[em.len() - 1] != 0xbc {
        return Err(CryptoError::AuthenticationFailed);
    }

    let db = &em[..em_len - h_len - 1];
    let h_prime = &em[em_len - h_len - 1..em_len - 1];

    // RFC 8017 9.1.2 step 8: the unused leading bits of maskedDB must be
    // zero; only DB (after unmasking, step 11) may have them cleared.
    let top_bits = 8 * em_len - em_bits;
    if top_bits > 0 && db[0] >> (8 - top_bits) != 0 {
        return Err(CryptoError::AuthenticationFailed);
    }

    let db_mask = mgf1(hash, h_prime, db.len())?;
    let mut masked_db = db.to_vec();
    for (b, m) in masked_db.iter_mut().zip(db_mask.iter()) {
        *b ^= m;
    }
    if top_bits > 0 {
        masked_db[0] &= 0xff >> top_bits;
    }

    // DB must be 0x00..00 01 salt.
    for b in &masked_db[..masked_db.len() - salt_len - 1] {
        if *b != 0x00 {
            return Err(CryptoError::AuthenticationFailed);
        }
    }
    if masked_db[masked_db.len() - salt_len - 1] != 0x01 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let salt = &masked_db[masked_db.len() - salt_len..];

    let zeros = [0u8; 8];
    let m_prime_hash = digest(hash, &[&zeros, m_hash, salt])?;
    if constant_time_eq(&m_prime_hash, h_prime) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// EME-OAEP encoding (RFC 8017 section 7.1.1) with the given label.
fn eme_oaep_encode(
    hash: HashFactory,
    rng: &mut impl CryptoRng,
    msg: &[u8],
    k: usize,
    label: &[u8],
) -> CryptoResult<Vec<u8>> {
    let h_len = hash()?.size();
    // Capacity may be negative for small keys and large digests.
    let capacity = match k.checked_sub(2 * h_len + 2) {
        Some(c) => c,
        None => {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ))
        }
    };
    if msg.len() > capacity {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidLength,
        ));
    }

    let l_hash = digest(hash, &[label])?;

    // Build EM = 0x00 || maskedSeed || maskedDB in a single buffer; the
    // seed and DB regions are masked in place.
    let mut em = alloc::vec![0u8; k];
    let (seed, db) = em[1..].split_at_mut(h_len);
    let db_len = db.len();
    db[..h_len].copy_from_slice(&l_hash);
    db[db_len - msg.len() - 1] = 0x01;
    db[db_len - msg.len()..].copy_from_slice(msg);

    rng.try_fill_bytes(seed)?;

    let db_mask = Zeroizing::new(mgf1(hash, seed, db_len)?);
    for (b, m) in db.iter_mut().zip(db_mask.iter()) {
        *b ^= m;
    }
    let seed_mask = Zeroizing::new(mgf1(hash, db, h_len)?);
    for (b, m) in seed.iter_mut().zip(seed_mask.iter()) {
        *b ^= m;
    }
    Ok(em)
}

/// EME-OAEP decoding with the given label, scanning and validating in constant
/// time to mitigate Manger oracle side channels.
fn eme_oaep_decode(hash: HashFactory, em: &[u8], label: &[u8]) -> CryptoResult<Vec<u8>> {
    let h_len = hash()?.size();
    if em.len() < 2 * h_len + 2 || em.len() > u32::MAX as usize {
        return Err(CryptoError::DecryptionFailed);
    }
    let masked_seed = &em[1..1 + h_len];
    let masked_db = &em[1 + h_len..];

    let seed_mask = Zeroizing::new(mgf1(hash, masked_db, h_len)?);
    let mut seed = Zeroizing::new(masked_seed.to_vec());
    for (b, m) in seed.iter_mut().zip(seed_mask.iter()) {
        *b ^= m;
    }
    let db_mask = Zeroizing::new(mgf1(hash, &seed, masked_db.len())?);
    let mut db = Zeroizing::new(masked_db.to_vec());
    for (b, m) in db.iter_mut().zip(db_mask.iter()) {
        *b ^= m;
    }

    let l_hash = digest(hash, &[label])?;
    let first_byte_ok = em[0].ct_eq(&0x00);
    let l_hash_ok = db[..h_len].ct_eq(&l_hash);

    // Constant-time scan over DB[h_len..] for 0x00* || 0x01 || M.
    let mut looking_done = Choice::from(0u8);
    let mut bad_pad = Choice::from(0u8);
    let mut sep_idx = 0u32;
    for (i, &b) in db.iter().enumerate().skip(h_len) {
        let is_zero = b.ct_eq(&0x00);
        let is_one = b.ct_eq(&0x01);
        sep_idx = u32::conditional_select(&sep_idx, &(i as u32), is_one & !looking_done);
        bad_pad |= !looking_done & !is_zero & !is_one;
        looking_done |= is_one;
    }

    let valid = first_byte_ok & l_hash_ok & looking_done & !bad_pad;
    if !bool::from(valid) {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok(db[(sep_idx as usize) + 1..].to_vec())
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::envelope::EvpHash;

    struct SplitMixRng(u64);
    impl CryptoRng for SplitMixRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            for chunk in out.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let b = (z ^ (z >> 31)).to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[test]
    fn public_key_rejects_even_small_and_oversized_components() {
        // Even modulus, n = 1, even exponent, e < 3 for n >= 4, oversized modulus.
        assert!(RsaPublicKey::from_components(&[0x00], &[0x03]).is_err());
        assert!(RsaPublicKey::from_components(&[0x01], &[0x03]).is_err());
        assert!(RsaPublicKey::from_components(&[0x02], &[0x03]).is_err());
        assert!(RsaPublicKey::from_components(&[0x10], &[0x03]).is_err());
        assert!(RsaPublicKey::from_components(&[0x0f], &[0x00]).is_err());
        assert!(RsaPublicKey::from_components(&[0x0f], &[0x02]).is_err());
        assert!(RsaPublicKey::from_components(&[0x0f], &[0x01]).is_err());

        let mut huge_n = alloc::vec![0xffu8; (MAX_RSA_MODULUS_BITS / 8) + 1];
        *huge_n.last_mut().unwrap() |= 1;
        assert!(RsaPublicKey::from_components(&huge_n, &[0x01, 0x00, 0x01]).is_err());

        // Small key (k < 11) must return an error instead of underflowing k - 11.
        let tiny_pub = RsaPublicKey::from_components(&[0xff, 0xff, 0xff], &[0x03]).unwrap();
        let mut rng = SplitMixRng(1);
        assert!(tiny_pub.encrypt_pkcs1v15(&mut rng, b"").is_err());
        assert!(tiny_pub.encrypt_pkcs1v15(&mut rng, b"a").is_err());
    }

    #[test]
    fn pss_encode_checked_add_prevents_overflow() {
        let mut rng = SplitMixRng(2);
        let key = RsaPrivateKey::generate(512, 65537, &mut rng).unwrap();
        assert_eq!(
            key.sign_pss(EvpHash::new_sha256, b"msg", usize::MAX, &mut rng),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidSalt
            ))
        );
    }

    #[test]
    fn composite_odd_exponent_keygen_enforces_gcd_one() {
        let mut rng = SplitMixRng(0x5a5a_1234_5678_9abc);
        for e in [9u64, 15u64] {
            let key = RsaPrivateKey::generate(512, e, &mut rng).unwrap();
            let p1 = key.p.as_ref().unwrap().sub(&Bn::one()).unwrap();
            let q1 = key.q.as_ref().unwrap().sub(&Bn::one()).unwrap();
            let e_bn = Bn::from_u64(e);
            assert!(p1.gcd(&e_bn).is_one(), "gcd(p-1, {e}) must be 1");
            assert!(q1.gcd(&e_bn).is_one(), "gcd(q-1, {e}) must be 1");
            let ct = key.public().encrypt_pkcs1v15(&mut rng, b"hello").unwrap();
            assert_eq!(key.decrypt_pkcs1v15(&ct).unwrap(), b"hello");
        }
    }

    #[test]
    fn decrypt_pkcs1v15_session_key_valid_invalid_and_wrong_length() {
        let mut rng = SplitMixRng(0x1122_3344_5566_7788);
        let key = RsaPrivateKey::generate(512, 65537, &mut rng).unwrap();
        let session_key = [0x42u8; 32];
        let fallback = [0x99u8; 32];

        let ct = key
            .public()
            .encrypt_pkcs1v15(&mut rng, &session_key)
            .unwrap();

        // Valid ciphertext overwrites key buffer.
        let mut out = fallback;
        key.decrypt_pkcs1v15_session_key(&ct, &mut out).unwrap();
        assert_eq!(out, session_key);

        let mut out_blinded = fallback;
        key.decrypt_pkcs1v15_session_key_blinded(&ct, &mut out_blinded, &mut rng)
            .unwrap();
        assert_eq!(out_blinded, session_key);

        // Corrupted ciphertext returns Ok(()) and preserves fallback key untouched.
        let mut bad_ct = ct.clone();
        bad_ct[10] ^= 0x01;
        let mut out_bad = fallback;
        key.decrypt_pkcs1v15_session_key(&bad_ct, &mut out_bad)
            .unwrap();
        assert_eq!(out_bad, fallback);

        // Valid ciphertext with mismatched expected length also preserves fallback.
        let mut wrong_len_buf = [0x77u8; 24];
        key.decrypt_pkcs1v15_session_key(&ct, &mut wrong_len_buf)
            .unwrap();
        assert_eq!(wrong_len_buf, [0x77u8; 24]);

        // Public length violations still return explicit errors.
        let mut too_big = alloc::vec![0u8; key.public().size() - 10];
        assert!(key.decrypt_pkcs1v15_session_key(&ct, &mut too_big).is_err());

        // Constant-time PartialEq on RsaPrivateKey.
        assert_eq!(key, key.clone());
        let mut modified = key.clone();
        modified.d.limbs[0] ^= 1;
        assert_ne!(key, modified);
    }

    #[test]
    fn der_empty_integer_and_large_lengths() {
        assert_eq!(der::encode_integer(&[]), alloc::vec![0x02, 0x01, 0x00]);
        assert_eq!(der::encode_integer(&[0, 0]), alloc::vec![0x02, 0x01, 0x00]);

        // 3-byte length (70_000 bytes > 65_535).
        let big = alloc::vec![0x55u8; 70_000];
        let encoded = der::encode_integer(&big);
        assert_eq!(encoded[0], 0x02);
        assert_eq!(encoded[1], 0x83);
        assert_eq!(&encoded[2..5], &[0x01, 0x11, 0x70]);
        let mut parser = der::Parser::new(&encoded);
        let parsed = parser.read_integer().unwrap();
        assert_eq!(parsed, big);
        assert!(parser.is_empty());
    }
}
