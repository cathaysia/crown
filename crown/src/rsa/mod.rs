#![forbid(unsafe_code)]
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

/// RSA public key: modulus and public exponent.
#[derive(Clone, Debug)]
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

impl core::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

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

impl RsaPublicKey {
    /// Build from big-endian component bytes.
    pub fn from_components(n: &[u8], e: &[u8]) -> CryptoResult<Self> {
        let n = Bn::from_be_bytes(n);
        let e = Bn::from_be_bytes(e);
        if n.is_zero() || e.is_zero() {
            return Err(CryptoError::InvalidKey("rsa: zero modulus or exponent"));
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

    pub fn n(&self) -> Vec<u8> {
        self.n.to_be_bytes()
    }

    pub fn e(&self) -> Vec<u8> {
        self.e.to_be_bytes()
    }

    /// Raw RSA primitive: `m^e mod n`. `m` is big-endian and must be
    /// shorter than the modulus.
    pub fn encrypt_raw(&self, m: &[u8]) -> CryptoResult<Vec<u8>> {
        let m_bn = Bn::from_be_bytes(m);
        if !m_bn.lt(&self.n) {
            return Err(CryptoError::InvalidParameter("rsa: value out of range"));
        }
        let c = m_bn.mod_pow(&self.e, &self.n)?;
        c.to_be_bytes_padded(self.size())
    }

    /// PKCS#1 v1.5 encryption (EME-PKCS1-v1_5).
    pub fn encrypt_pkcs1v15(&self, rng: &mut impl CryptoRng, msg: &[u8]) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(eme_pkcs1_encode(rng, msg, self.size())?);
        self.encrypt_raw(&em)
    }

    /// OAEP encryption (EME-OAEP with the given hash and empty label).
    pub fn encrypt_oaep(
        &self,
        hash: HashFactory,
        rng: &mut impl CryptoRng,
        msg: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(eme_oaep_encode(hash, rng, msg, self.size(), &[])?);
        self.encrypt_raw(&em)
    }

    /// Verify a PKCS#1 v1.5 signature over `msg`.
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
        emsa_pss_verify(hash, &m_hash, &em, em_bits, salt_len)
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
            return Err(CryptoError::InvalidKey("rsa: zero private exponent"));
        }
        let opt = |v: Option<&[u8]>| v.map(Bn::from_be_bytes);
        Ok(RsaPrivateKey {
            public,
            d,
            p: opt(p),
            q: opt(q),
            dp: opt(dp),
            dq: opt(dq),
            qinv: opt(qinv),
        })
    }

    pub fn public(&self) -> &RsaPublicKey {
        &self.public
    }

    /// Generate a `bits`-bit key pair with public exponent `e`
    /// (OpenSSL-style prime generation; see [`prime`]).
    pub fn generate(bits: usize, e: u64, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        if bits < 512 || !bits.is_multiple_of(2) {
            return Err(CryptoError::InvalidParameter(
                "rsa: key size must be an even number >= 512",
            ));
        }
        if e < 3 || e.is_multiple_of(2) {
            return Err(CryptoError::InvalidParameter(
                "rsa: exponent must be odd and >= 3",
            ));
        }

        let half = bits / 2;
        let e_bn = Bn::from_u64(e);

        let p = Zeroizing::new(prime::generate_prime(half, e, rng)?);
        // FIPS 186-4 B.3.3: |p - q| must be large.
        let q = loop {
            let q = Zeroizing::new(prime::generate_prime(half, e, rng)?);
            let (lo, hi) = if p.lt(&q) { (&*p, &*q) } else { (&*q, &*p) };
            let diff = Zeroizing::new(hi.sub(lo)?);
            if diff.bit_len() >= half - 100 {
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
        let mut dp = Zeroizing::new(d.modulus(&p1));
        let mut dq = Zeroizing::new(d.modulus(&q1));
        let mut qinv = Zeroizing::new(q.mod_inverse(&p)?);

        Ok(RsaPrivateKey {
            public: RsaPublicKey { n, e: e_bn },
            d: core::mem::replace(&mut *d, Bn::zero()),
            p: Some(core::mem::replace(&mut *p, Bn::zero())),
            q: Some(core::mem::replace(&mut *q, Bn::zero())),
            dp: Some(core::mem::replace(&mut *dp, Bn::zero())),
            dq: Some(core::mem::replace(&mut *dq, Bn::zero())),
            qinv: Some(core::mem::replace(&mut *qinv, Bn::zero())),
        })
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
        let d_bytes = Zeroizing::new(self.d.to_be_bytes());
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
            "rsa: failed to derive blinding factor",
        ))
    }

    /// CRT modular exponentiation using constant-time Montgomery arithmetic
    /// and constant-time modular subtraction (`m1 - m2 mod p`).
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
        let hq = Zeroizing::new(h.mul(q));
        Ok(Zeroizing::new(m2.add(&hq)))
    }

    /// Raw RSA private primitive with multiplicative blinding and Bellcore CRT
    /// fault verification.
    fn decrypt_raw_with_blinding(
        &self,
        c: &[u8],
        rng: Option<&mut dyn CryptoRng>,
    ) -> CryptoResult<Vec<u8>> {
        let k = self.public.size();
        if c.len() != k {
            return Err(CryptoError::InvalidParameter(
                "rsa: ciphertext length mismatch",
            ));
        }
        let c_bn = Bn::from_be_bytes(c);
        if !c_bn.lt(&self.public.n) {
            return Err(CryptoError::InvalidParameter(
                "rsa: ciphertext out of range",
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

        let (used_crt, m_blind) = match (&self.p, &self.q, &self.dp, &self.dq, &self.qinv) {
            (Some(p), Some(q), Some(dp), Some(dq), Some(qinv)) => {
                (true, Self::crt_mod_pow(&c_work, p, q, dp, dq, qinv)?)
            }
            _ => (
                false,
                Zeroizing::new(c_work.mod_pow_odd_consttime(&self.d, &self.public.n)?),
            ),
        };

        let mut m = match &r_inv {
            Some(inv) => Zeroizing::new(m_blind.mod_mul_odd_consttime(inv, &self.public.n)?),
            None => m_blind,
        };

        // Bellcore CRT fault check: verify m^e == c (mod n) whenever the CRT
        // path ran. On mismatch, fall back to blinded direct exponentiation
        // with `d` and re-verify before returning an error.
        if used_crt {
            let check = m.mod_pow(&self.public.e, &self.public.n)?;
            let check_bytes = check.to_be_bytes_padded(k)?;
            if !constant_time_eq(&check_bytes, c) {
                let fb_blind =
                    Zeroizing::new(c_work.mod_pow_odd_consttime(&self.d, &self.public.n)?);
                let fb = match &r_inv {
                    Some(inv) => {
                        Zeroizing::new(fb_blind.mod_mul_odd_consttime(inv, &self.public.n)?)
                    }
                    None => fb_blind,
                };
                let fb_check = fb.mod_pow(&self.public.e, &self.public.n)?;
                let fb_check_bytes = fb_check.to_be_bytes_padded(k)?;
                if !constant_time_eq(&fb_check_bytes, c) {
                    return Err(CryptoError::DecryptionFailed);
                }
                m = fb;
            }
        }

        m.to_be_bytes_padded(k)
    }

    /// Raw RSA private primitive. Uses CRT with blinding and Bellcore fault
    /// verification when the factors are present, otherwise `d`.
    pub fn decrypt_raw(&self, c: &[u8]) -> CryptoResult<Vec<u8>> {
        self.decrypt_raw_with_blinding(c, None)
    }

    /// Raw RSA private primitive with fresh randomized blinding from `rng`.
    pub fn decrypt_raw_blinded(&self, c: &[u8], rng: &mut impl CryptoRng) -> CryptoResult<Vec<u8>> {
        self.decrypt_raw_with_blinding(c, Some(rng))
    }

    /// PKCS#1 v1.5 decryption.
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

    /// OAEP decryption with the given hash and empty label.
    pub fn decrypt_oaep(&self, hash: HashFactory, ct: &[u8]) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(self.decrypt_raw_with_blinding(ct, None)?);
        eme_oaep_decode(hash, &em, &[])
    }

    /// OAEP decryption with the given hash, empty label, and fresh randomized
    /// blinding from `rng`.
    pub fn decrypt_oaep_blinded(
        &self,
        hash: HashFactory,
        ct: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(self.decrypt_raw_with_blinding(ct, Some(rng))?);
        eme_oaep_decode(hash, &em, &[])
    }

    /// PKCS#1 v1.5 signature over `msg` (EMSA-PKCS1-v1_5).
    pub fn sign_pkcs1v15(&self, hash: HashFactory, msg: &[u8]) -> CryptoResult<Vec<u8>> {
        let em = Zeroizing::new(emsa_pkcs1_encode(hash, msg, self.public.size())?);
        self.decrypt_raw_with_blinding(&em, None)
    }

    /// PKCS#1 v1.5 signature over `msg` with fresh randomized blinding from
    /// `rng`.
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
    pub fn sign_pss(
        &self,
        hash: HashFactory,
        msg: &[u8],
        salt_len: usize,
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let em_bits = self.public.n.bit_len() - 1;
        let em = Zeroizing::new(emsa_pss_encode(hash, msg, em_bits, salt_len, rng)?);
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
    if msg.len() > k - 11 {
        return Err(CryptoError::InvalidParameter("rsa: message too long"));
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
/// signatures, keyed by the hash factory (RFC 8017 section 9.2 note 1).
/// Beyond the original md5/sha1/sha2 table this accepts the SHA-2
/// truncations, SHA-3, SM3 and RIPEMD-160 entries the OpenSSL default
/// provider registers as RSA signature digests. MD5-SHA1 is signed raw
/// (no DigestInfo wrapper, `None`).
fn digestinfo_prefix(hash: HashFactory) -> CryptoResult<Option<&'static [u8]>> {
    use crate::envelope::EvpHash;

    const TABLE: &[(HashFactory, &[u8])] = &[
        #[cfg(feature = "legacy")]
        (
            EvpHash::new_md2,
            &[
                0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x02,
                0x05, 0x00, 0x04, 0x10,
            ],
        ),
        #[cfg(feature = "legacy")]
        (
            EvpHash::new_md4,
            &[
                0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x04,
                0x05, 0x00, 0x04, 0x10,
            ],
        ),
        #[cfg(feature = "legacy")]
        (
            EvpHash::new_md5,
            &[
                0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
                0x05, 0x00, 0x04, 0x10,
            ],
        ),
        (
            EvpHash::new_sha1,
            &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
        ),
        (
            EvpHash::new_ripemd160,
            &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00, 0x04,
                0x14,
            ],
        ),
        (
            EvpHash::new_sha224,
            &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x04, 0x05, 0x00, 0x04, 0x1c,
            ],
        ),
        (
            EvpHash::new_sha256,
            &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
        ),
        (
            EvpHash::new_sha384,
            &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
        ),
        (
            EvpHash::new_sha512,
            &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        ),
        (
            EvpHash::new_sha512_224,
            &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x05, 0x05, 0x00, 0x04, 0x1c,
            ],
        ),
        (
            EvpHash::new_sha512_256,
            &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x06, 0x05, 0x00, 0x04, 0x20,
            ],
        ),
        (
            EvpHash::new_sha3_224,
            &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x07, 0x05, 0x00, 0x04, 0x1c,
            ],
        ),
        (
            EvpHash::new_sha3_256,
            &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x08, 0x05, 0x00, 0x04, 0x20,
            ],
        ),
        (
            EvpHash::new_sha3_384,
            &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x09, 0x05, 0x00, 0x04, 0x30,
            ],
        ),
        (
            EvpHash::new_sha3_512,
            &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x0a, 0x05, 0x00, 0x04, 0x40,
            ],
        ),
        // SM3: OpenSSL's `rsa_sign.c` comment says OID 1.2.156.10197.1.401
        // but encodes 1.2.156.10197.1.504 (sm3WithRSAEncryption). We follow
        // the actual encoding so RSA-SM3 signatures interop with OpenSSL.
        (
            EvpHash::new_sm3,
            &[
                0x30, 0x30, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x78,
                0x05, 0x00, 0x04, 0x20,
            ],
        ),
    ];

    for (h, prefix) in TABLE {
        if core::ptr::fn_addr_eq(*h, hash) {
            return Ok(Some(prefix));
        }
    }
    #[cfg(feature = "legacy")]
    if core::ptr::fn_addr_eq(EvpHash::new_md5_sha1 as HashFactory, hash) {
        return Ok(None);
    }
    Err(CryptoError::UnsupportedOperation("rsa: unsupported digest"))
}

/// EMSA-PKCS1-v1_5 encoding (RFC 8017 section 9.2). MD5-SHA1 is special:
/// the signed value is the raw 36-byte digest without a DigestInfo wrapper
/// (matching OpenSSL's `RSA-MD5-SHA1`).
fn emsa_pkcs1_encode(hash: HashFactory, msg: &[u8], em_len: usize) -> CryptoResult<Vec<u8>> {
    let mut h = hash()?;
    h.update(msg);
    let digest = h.sum();

    let prefix = digestinfo_prefix(hash)?;
    let t_len = prefix.map_or(0, |p| p.len()) + digest.len();
    if em_len < t_len + 11 {
        return Err(CryptoError::InvalidParameter("rsa: message too long"));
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
    if em_len < h_len + salt_len + 2 {
        return Err(CryptoError::InvalidParameter(
            "rsa: encoding error (salt too long)",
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
        None => return Err(CryptoError::InvalidParameter("rsa: message too long")),
    };
    if msg.len() > capacity {
        return Err(CryptoError::InvalidParameter("rsa: message too long"));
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
