//! DSA (FIPS 186-4) with SHA-256.
//!
//! Signature is `(r, s)` over the multiplicative subgroup of order `q`
//! modulo `p`. Nonces come from the caller-supplied [`CryptoRng`]; for the
//! deterministic RFC 6979 path feed it an HMAC-DRBG derived from the key.

use crate::ecdsa::{digest, DigestId};
use crate::error::{CryptoError, CryptoResult};
use crate::internal::bn::Bn;
use crate::rng::CryptoRng;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};
/// DSA domain parameters: prime modulus `p`, subgroup order `q`, base `g`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsaParams {
    pub(crate) p: Bn,
    pub(crate) q: Bn,
    pub(crate) g: Bn,
}

impl DsaParams {
    /// 2048-bit DSA parameters with a 256-bit subgroup order (FIPS 186-4
    /// L = 2048, N = 256). The published parameter set used in RFC 6979
    /// A.2.2 (originating from the NIST DSA parameter validation set).
    pub fn dsa_2048_256() -> Self {
        Self {
            p: bn_hex(
                "9DB6FB5951B66BB6FE1E140F1D2CE5502374161FD6538DF1648218642F0B5C48
             C8F7A41AADFA187324B87674FA1822B00F1ECF8136943D7C55757264E5A1A44F
             FE012E9936E00C1D3E9310B01C7D179805D3058B2A9F4BB6F9716BFE6117C6B5
             B3CC4D9BE341104AD4A80AD6C94E005F4B993E14F091EB51743BF33050C38DE2
             35567E1B34C3D6A5C0CEAA1A0F368213C3D19843D0B4B09DCB9FC72D39C8DE41
             F1BF14D4BB4563CA28371621CAD3324B6A2D392145BEBFAC748805236F5CA2FE
             92B871CD8F9C36D3292B5509CA8CAA77A2ADFC7BFD77DDA6F71125A7456FEA15
             3E433256A2261C6A06ED3693797E7995FAD5AABBCFBE3EDA2741E375404AE25B",
            ),
            q: bn_hex("F2C3119374CE76C9356990B465374A17F23F9ED35089BD969F61C6DDE9998C1F"),
            g: bn_hex(
                "5C7FF6B06F8F143FE8288433493E4769C4D988ACE5BE25A0E24809670716C613
             D7B0CEE6932F8FAA7C44D2CB24523DA53FBE4F6EC3595892D1AA58C4328A06C4
             6A15662E7EAA703A1DECF8BBB2D05DBE2EB956C142A338661D10461C0D135472
             085057F3494309FFA73C611F78B32ADBB5740C361C9F35BE90997DB2014E2EF5
             AA61782F52ABEB8BD6432C4DD097BC5423B285DAFB60DC364E8161F4A2A35ACA
             3A10B1C4D203CC76A470A33AFDCBDD92959859ABD8B56E1725252D78EAC66E71
             BA9AE3F1DD2487199874393CD4D832186800654760E1E34C09E4D155179F9EC0
             DC4473F996BDCE6EED1CABED8B6F116F7AD9CF505DF0F998E34AB27514B0FFE7",
            ),
        }
    }

    /// Construct domain parameters from big-endian `(p, q, g)` bytes.
    pub fn from_components(p: &[u8], q: &[u8], g: &[u8]) -> CryptoResult<Self> {
        Self::from_bn(
            Bn::from_be_bytes(p),
            Bn::from_be_bytes(q),
            Bn::from_be_bytes(g),
        )
    }

    pub(crate) fn from_bn(p: Bn, q: Bn, g: Bn) -> CryptoResult<Self> {
        // Cap untrusted SPKI parameters. A multi-megabyte `p` is rejected
        // before any exponentiation (unbounded DSA parameter DoS).
        if p.bit_len() > 16_384 || q.bit_len() > 16_384 {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        if !p.is_odd() || p.bit_len() < 2 {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        if !q.is_odd() || q.bit_len() < 2 || !q.lt(&p) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        if g.is_zero() || g.is_one() || !g.lt(&p) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        Ok(Self { p, q, g })
    }

    /// Minimal big-endian bytes of `p`.
    pub fn p_bytes(&self) -> Vec<u8> {
        self.p.to_be_bytes()
    }

    /// Minimal big-endian bytes of `q`.
    pub fn q_bytes(&self) -> Vec<u8> {
        self.q.to_be_bytes()
    }

    /// Minimal big-endian bytes of `g`.
    pub fn g_bytes(&self) -> Vec<u8> {
        self.g.to_be_bytes()
    }

    /// Generate DSA domain parameters `(p, q, g)` per FIPS 186-4 A.1.2.1.2
    /// (probable primes, hash-based), matching OpenSSL's
    /// `ffc_params_generate`. Supported pairs: `(2048, 224)`, `(2048, 256)`
    /// and `(3072, 256)`. The generator is the canonical small-base search
    /// of A.2.3 starting at `h = 2`.
    #[cfg(feature = "alloc")]
    pub fn generate(l: usize, n: usize, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        generate_params_inner(l, n, rng)
    }
}

/// DSA digital signature `(r, s)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsaSignature {
    r: Bn,
    s: Bn,
}

impl DsaSignature {
    /// Construct a signature from big-endian `(r, s)` component bytes.
    pub fn from_components(r: &[u8], s: &[u8]) -> CryptoResult<Self> {
        if r.is_empty() || s.is_empty() {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::InvalidEncoding,
            ));
        }
        Self::from_bn(Bn::from_be_bytes(r), Bn::from_be_bytes(s))
    }

    pub(crate) fn from_bn(r: Bn, s: Bn) -> CryptoResult<Self> {
        if r.is_zero() || s.is_zero() {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::OutOfRange,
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
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        crate::internal::ec::encode_der_sig(&self.r, &self.s)
    }

    /// Decode from ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub fn from_der(der: &[u8]) -> CryptoResult<Self> {
        let (r, s) = crate::internal::ec::decode_der_sig(der)?;
        Self::from_bn(r, s)
    }
}

/// DSA public key bound to its [`DsaParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsaPublicKey {
    params: DsaParams,
    y: Bn,
}

impl DsaPublicKey {
    /// Parse a big-endian public key `y` under `params`, validating `1 < y < p`.
    pub fn from_bytes(params: DsaParams, y: &[u8]) -> CryptoResult<Self> {
        Self::from_bn(params, Bn::from_be_bytes(y))
    }

    pub(crate) fn from_bn(params: DsaParams, y: Bn) -> CryptoResult<Self> {
        if y.is_zero() || y.is_one() || !y.lt(&params.p) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        Ok(Self { params, y })
    }

    /// Domain parameters bound to this public key.
    pub fn params(&self) -> &DsaParams {
        &self.params
    }

    /// Minimal big-endian bytes of `y`.
    pub fn y_bytes(&self) -> Vec<u8> {
        self.y.to_be_bytes()
    }

    /// Verify a DSA signature over `msg` digested with `hash`.
    ///
    /// `w = s^{-1}`, `u1 = H w`, `u2 = r w`, `v = (g^{u1} y^{u2} mod p) mod q`,
    /// accept iff `v == r`. Rejects `r, s` outside `[1, q-1]`.
    pub fn verify(&self, hash: DigestId, msg: &[u8], sig: &DsaSignature) -> CryptoResult<()> {
        let p = &self.params.p;
        let q = &self.params.q;
        if sig.r.is_zero() || !sig.r.lt(q) || sig.s.is_zero() || !sig.s.lt(q) {
            return Err(CryptoError::AuthenticationFailed);
        }
        if self.y.is_zero() || self.y.is_one() || !self.y.lt(p) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let h = hash_to_int(&digest(hash, msg), q);

        let w = sig
            .s
            .mod_inverse(q)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let u1 = h.modmul(&w, q);
        let u2 = sig.r.modmul(&w, q);

        let gu1 = self.params.g.mod_pow_odd_consttime(&u1, p).map_err(|_| {
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidValue)
        })?;
        let yu2 = self.y.mod_pow_odd_consttime(&u2, p).map_err(|_| {
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidValue)
        })?;
        let v = gu1.modmul(&yu2, p).modulus(q);
        if v == sig.r {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

/// DSA private key bound to its [`DsaParams`]: private `x` and public `y = g^x mod p`.
#[derive(Clone)]
pub struct DsaPrivateKey {
    params: DsaParams,
    x: Bn,
    y: Bn,
}

impl core::fmt::Debug for DsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DsaPrivateKey")
            .field("params", &self.params)
            .field("x", &"<redacted>")
            .field("y", &self.y)
            .finish()
    }
}

impl Drop for DsaPrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for DsaPrivateKey {}

impl PartialEq for DsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        if self.params != other.params {
            return false;
        }
        let a = self.to_bytes();
        let b = other.to_bytes();
        let x_eq = crate::utils::subtle::constant_time_eq(&a, &b);
        x_eq & (self.y == other.y)
    }
}

impl Eq for DsaPrivateKey {}

impl DsaPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.x.zeroize();
    }

    /// Generate a DSA private key from `params`.
    pub fn generate(params: DsaParams, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let mut x = sample_k(&params.q, rng).map_err(|err| match err {
            CryptoError::SigningFailed("dsa: failed to sample nonce") => {
                CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar)
            }
            other => other,
        })?;
        let y = match params.g.mod_pow_odd_consttime(&x, &params.p) {
            Ok(y) => y,
            Err(_) => {
                x.zeroize();
                return Err(CryptoError::InvalidKey(crate::error::KeyError::Other(
                    "dsa: public key exponentiation failed",
                )));
            }
        };
        Ok(Self { params, x, y })
    }

    /// Parse a big-endian private key `x` under `params`, validating `1 <= x < q`
    /// and computing `y = g^x mod p`.
    pub fn from_bytes(params: DsaParams, x: &[u8]) -> CryptoResult<Self> {
        let mut x = Bn::from_be_bytes(x);
        if !x.ct_in_range_1_to(&params.q) {
            x.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let y = match params.g.mod_pow_odd_consttime(&x, &params.p) {
            Ok(y) => y,
            Err(_) => {
                x.zeroize();
                return Err(CryptoError::InvalidKey(crate::error::KeyError::Other(
                    "dsa: public key exponentiation failed",
                )));
            }
        };
        Ok(Self { params, x, y })
    }

    #[cfg(test)]
    pub(crate) fn from_bn(params: DsaParams, mut x: Bn, y: Bn) -> CryptoResult<Self> {
        if !x.ct_in_range_1_to(&params.q) {
            x.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        if y.is_zero() || y.is_one() || !y.lt(&params.p) {
            x.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        Ok(Self { params, x, y })
    }

    /// Domain parameters bound to this private key.
    pub fn params(&self) -> &DsaParams {
        &self.params
    }

    /// Export the private key `x` as big-endian bytes padded to `q.byte_len()`.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let len = self.params.q.byte_len();
        let mut out = Zeroizing::new(vec![0u8; len]);
        for i in 0..len {
            let limb = self.x.limbs.get(i / 8).copied().unwrap_or(0);
            out[len - 1 - i] = (limb >> ((i % 8) * 8)) as u8;
        }
        out
    }

    /// Derive the corresponding [`DsaPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> DsaPublicKey {
        DsaPublicKey {
            params: self.params.clone(),
            y: self.y.clone(),
        }
    }

    /// Sign `msg` digested with `hash`.
    ///
    /// `r = (g^k mod p) mod q`, `s = k^{-1} (H(m) + x r) mod q` with `k`
    /// random in `[1, q-1]`.
    #[must_use = "result must be used"]
    pub fn sign(
        &self,
        hash: DigestId,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<DsaSignature> {
        let params = &self.params;
        let p = &params.p;
        let q = &params.q;
        if !self.x.ct_in_range_1_to(q) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let h = hash_to_int(&digest(hash, msg), q);

        for _ in 0..128 {
            let k = Zeroizing::new(sample_k(q, rng)?);
            let gk = Zeroizing::new(
                params
                    .g
                    .mod_pow_odd_consttime(&k, p)
                    .map_err(|_| CryptoError::SigningFailed("dsa: r exponentiation failed"))?,
            );
            let r = gk.mod_mul_odd_consttime(&Bn::one(), q)?;
            if r.is_zero() {
                continue;
            }
            // s = k^{-1} (H + x r) mod q
            let kinv = Zeroizing::new(k.mod_inv_prime_consttime(q)?);
            let xr = Zeroizing::new(self.x.mod_mul_odd_consttime(&r, q)?);
            let e_plus = Zeroizing::new(h.add_mod_consttime(&xr, q));
            let s = kinv.mod_mul_odd_consttime(&e_plus, q)?;
            if s.is_zero() {
                continue;
            }
            return Ok(DsaSignature { r, s });
        }
        Err(CryptoError::SigningFailed(
            "dsa: failed to produce signature",
        ))
    }
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn bn_hex(s: &str) -> Bn {
    Bn::from_be_bytes(&hex_to_bytes(s))
}

/// FIPS 186-4 B.2: leftmost `min(N, outlen)` bits of the hash as an
/// integer, reduced mod `q`.
fn hash_to_int(hash: &[u8], q: &Bn) -> Bn {
    let q_bits = q.bit_len();
    let h_bits = hash.len() * 8;
    let keep = q_bits.min(h_bits);
    let mut e = Bn::from_be_bytes(hash);
    if h_bits > keep {
        for _ in 0..(h_bits - keep) {
            e.shr1();
        }
    }
    e.modulus(q)
}

/// Sample `k` uniformly in `[1, q-1]`.
fn sample_k(q: &Bn, rng: &mut impl CryptoRng) -> CryptoResult<Bn> {
    let q_bits = q.bit_len();
    let buf_len = q_bits.div_ceil(8);
    let excess_bits = buf_len * 8 - q_bits;
    let mut buf = Zeroizing::new(vec![0u8; buf_len]);
    for _ in 0..128 {
        rng.try_fill_bytes(&mut buf)?;
        if excess_bits > 0 {
            buf[0] &= 0xffu8 >> excess_bits;
        }
        let mut k = Bn::from_be_bytes(&buf);
        if k.ct_in_range_1_to(q) {
            return Ok(k);
        }
        k.zeroize();
    }
    Err(CryptoError::SigningFailed("dsa: failed to sample nonce"))
}

/// Miller-Rabin rounds for `l`-bit candidates (mirrors rsa::prime policy).
#[cfg(feature = "alloc")]
fn mr_rounds(l: usize) -> usize {
    if l > 2048 {
        128
    } else {
        64
    }
}

/// Increment a big-endian byte string by one (the FFC seed counter).
#[cfg(feature = "alloc")]
fn inc_be(buf: &mut [u8]) {
    for k in (0..buf.len()).rev() {
        buf[k] = buf[k].wrapping_add(1);
        if buf[k] != 0 {
            break;
        }
    }
}

#[cfg(feature = "alloc")]
fn generate_params_inner(l: usize, n: usize, rng: &mut impl CryptoRng) -> CryptoResult<DsaParams> {
    let hash: fn(&[u8]) -> Vec<u8>;
    let seedlen: usize;
    match (l, n) {
        (2048, 224) => {
            hash = |d: &[u8]| crate::hash::sha256::sum224(d).to_vec();
            seedlen = 28;
        }
        (2048, 256) | (3072, 256) => {
            hash = |d: &[u8]| crate::hash::sha256::sum256(d).to_vec();
            seedlen = 32;
        }
        _ => {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ))
        }
    }
    let outlen = seedlen * 8;
    let n_chunks = (l - 1) / outlen;
    let max_counter = 4 * l - 1;
    let primes = crate::rsa::prime::small_primes_for_testing();

    loop {
        // Steps (3)-(6): draw a seed and derive the N-bit prime q. The
        // top and bottom bits are forced; only the low N bits of the
        // digest are used (equal to the whole digest for our sizes).
        let mut seed = alloc::vec![0u8; seedlen];
        rng.try_fill_bytes(&mut seed)?;
        let mut q_bytes = hash(&seed);
        q_bytes[0] |= 0x80;
        q_bytes[n / 8 - 1] |= 0x01;
        let q = Bn::from_be_bytes(&q_bytes);
        if primes.iter().any(|&d| q.rem_small(d) == 0) {
            continue;
        }
        if !crate::rsa::prime::is_probable_prime(&q, 64, rng)? {
            continue;
        }

        // Steps (7)-(11): search for p over the counter. `buf` holds
        // seed + offset + j; it is incremented before each hash so the
        // offset advances by n + 1 per counter iteration.
        let two_q = q.add(&q);
        let one = Bn::one();
        let mut buf = seed.clone();
        for _i in 0..=max_counter {
            // W = sum V(j) * 2^(outlen * j): byte-concatenation in
            // big-endian order.
            let mut w = alloc::vec![0u8; (n_chunks + 1) * seedlen];
            for j in 0..=n_chunks {
                inc_be(&mut buf);
                let v = hash(&buf);
                let off = w.len() - (j + 1) * seedlen;
                w[off..off + seedlen].copy_from_slice(&v);
            }
            // X = (W mod 2^(L-1)) + 2^(L-1): truncate to L bits, then
            // force the top bit.
            let l_bytes = l / 8;
            let x_bytes = &w[w.len() - l_bytes..];
            let mut x = Bn::from_be_bytes(x_bytes);
            x.set_bit(l - 1);

            let c = x.modulus(&two_q);
            let p = x.sub(&c.sub(&one)?)?;
            if p.bit_len() != l {
                continue;
            }
            if primes.iter().any(|&d| p.rem_small(d) == 0) {
                continue;
            }
            if !crate::rsa::prime::is_probable_prime(&p, mr_rounds(l), rng)? {
                continue;
            }

            // A.2.3: g = h^((p-1)/q) mod p for the first h >= 2 giving g > 1.
            let pm1 = p.sub(&one)?;
            let (e, rem) = pm1.divrem(&q)?;
            if !rem.is_zero() {
                return Err(CryptoError::InvalidParameter(
                    crate::error::ParameterError::InvalidDomain,
                ));
            }
            let mut h = Bn::from_u64(2);
            for _ in 0..256 {
                let g = h.mod_pow(&e, &p)?;
                if !g.is_one() {
                    return Ok(DsaParams { p, q, g });
                }
                h = h.add(&one);
            }
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        // Counter exhausted for this seed; draw a fresh one.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_bn_hex(s: &str) -> Bn {
        let mut s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if s.len() % 2 == 1 {
            s.insert(0, '0');
        }
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        Bn::from_be_bytes(&bytes)
    }

    /// Parameter sanity: sizes, `1 < g < p`, and `g^q ≡ 1 (mod p)`.
    #[test]
    fn params_sanity() {
        let params = DsaParams::dsa_2048_256();
        assert_eq!(params.p.bit_len(), 2048, "p is 2048-bit");
        assert_eq!(params.q.bit_len(), 256, "q is 256-bit");
        assert!(params.q.lt(&params.p));
        assert!(params.g.lt(&params.p));
        assert!(!params.g.is_zero() && !params.g.is_one());
        // g^q ≡ 1 mod p  (g has order q)
        let gq = params
            .g
            .mod_pow_odd_consttime(&params.q, &params.p)
            .unwrap();
        assert!(gq.is_one(), "g^q must be 1 mod p");

        let rt =
            DsaParams::from_components(&params.p_bytes(), &params.q_bytes(), &params.g_bytes())
                .unwrap();
        assert_eq!(rt, params);

        assert_eq!(
            DsaParams::from_components(&[2], &[3], &[2]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DsaParams::from_components(&[23], &[2], &[2]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DsaParams::from_components(&[23], &[11], &[1]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DsaParams::from_components(&[23], &[11], &[23]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );

        // 16385-bit modulus: one bit above the SPKI cap.
        let mut huge_p = alloc::vec![0u8; 2049];
        huge_p[0] = 0x01;
        huge_p[2048] = 0x03;
        assert_eq!(
            DsaParams::from_components(&huge_p, &[3], &[2]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
    }

    /// Rng that yields a single pre-chosen nonce.
    struct FixedK {
        k: Vec<u8>,
        used: bool,
    }
    impl CryptoRng for FixedK {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            if !self.used {
                let n = out.len().min(self.k.len());
                let start = self.k.len().saturating_sub(out.len());
                if self.k.len() >= out.len() {
                    out[..n].copy_from_slice(&self.k[start..start + n]);
                } else {
                    let pad = out.len() - self.k.len();
                    out[pad..].copy_from_slice(&self.k);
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

    /// RFC 6979 A.2.2 — DSA 2048-bit with SHA-256, message "sample".
    /// Public key matches the published `y`, and `(r, s)` matches with
    /// the published `k`.
    #[test]
    fn rfc6979_dsa2048_sha256_sample() {
        let params = DsaParams::dsa_2048_256();
        let x = test_bn_hex("69C7548C21D0DFEA6B9A51C9EAD4E27C33D3B3F180316E5BCAB92C933F0E4DBC");
        let expect_y = test_bn_hex(
            "667098C654426C78D7F8201EAC6C203EF030D43605032C2F1FA937E5237DBD94
             9F34A0A2564FE126DC8B715C5141802CE0979C8246463C40E6B6BDAA2513FA61
             1728716C2E4FD53BC95B89E69949D96512E873B9C8F8DFD499CC312882561ADE
             CB31F658E934C0C197F2C4D96B05CBAD67381E7B768891E4DA3843D24D94CDFB
             5126E9B8BF21E8358EE0E0A30EF13FD6A664C0DCE3731F7FB49A4845A4FD8254
             687972A2D382599C9BAC4E0ED7998193078913032558134976410B89D2C171D1
             23AC35FD977219597AA7D15C1A9A428E59194F75C721EBCBCFAE44696A499AFA
             74E04299F132026601638CB87AB79190D4A0986315DA8EEC6561C938996BEADF",
        );
        let key = DsaPrivateKey::from_bytes(params.clone(), &x.to_be_bytes()).unwrap();
        let pk = key.public_key();
        let yb = pk.y.to_be_bytes_padded(256).unwrap();
        let eb = expect_y.to_be_bytes_padded(256).unwrap();
        assert_eq!(yb, eb, "published y");
        assert_eq!(DsaPublicKey::from_bytes(params, &pk.y_bytes()).unwrap(), pk);

        let k = test_bn_hex("8926A27C40484216F052F4427CFD5647338B7B3939BC6573AF4333569D597C52");
        let expect_r =
            test_bn_hex("EACE8BDBBE353C432A795D9EC556C6D021F7A03F42C36E9BC87E4AC7932CC809");
        let expect_s =
            test_bn_hex("7081E175455F9247B812B74583E9E94F9EA79BD640DC962533B0680793A38D53");

        let msg = b"sample";
        let mut rng = FixedK {
            k: k.to_be_bytes_padded(32).unwrap(),
            used: false,
        };
        let sig = key.sign(DigestId::Sha256, msg, &mut rng).unwrap();
        assert_eq!(
            sig.r.to_be_bytes_padded(32).unwrap(),
            expect_r.to_be_bytes_padded(32).unwrap(),
            "r"
        );
        assert_eq!(
            sig.s.to_be_bytes_padded(32).unwrap(),
            expect_s.to_be_bytes_padded(32).unwrap(),
            "s"
        );
        let der = sig.to_der();
        assert_eq!(DsaSignature::from_der(&der).unwrap(), sig);
        assert_eq!(
            DsaSignature::from_components(&sig.r_bytes(), &sig.s_bytes()).unwrap(),
            sig
        );

        assert_eq!(pk.verify(DigestId::Sha256, msg, &sig), Ok(()));
        assert_eq!(
            pk.verify(DigestId::Sha256, b"taste", &sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    /// RFC 6979 A.2.2 — DSA 2048-bit with SHA-256, message "test".
    #[test]
    fn rfc6979_dsa2048_sha256_test() {
        let params = DsaParams::dsa_2048_256();
        let x = test_bn_hex("69C7548C21D0DFEA6B9A51C9EAD4E27C33D3B3F180316E5BCAB92C933F0E4DBC");
        let k = test_bn_hex("1D6CE6DDA1C5D37307839CD03AB0A5CBB18E60D800937D67DFB4479AAC8DEAD7");
        let expect_r =
            test_bn_hex("8190012A1969F9957D56FCCAAD223186F423398D58EF5B3CEFD5A4146A4476F0");
        let expect_s =
            test_bn_hex("7452A53F7075D417B4B013B278D1BB8BBD21863F5E7B1CEE679CF2188E1AB19E");

        let key = DsaPrivateKey::from_bytes(params, &x.to_be_bytes()).unwrap();
        let pk = key.public_key();
        let msg = b"test";
        let mut rng = FixedK {
            k: k.to_be_bytes_padded(32).unwrap(),
            used: false,
        };
        let sig = key.sign(DigestId::Sha256, msg, &mut rng).unwrap();
        assert_eq!(
            sig.r.to_be_bytes_padded(32).unwrap(),
            expect_r.to_be_bytes_padded(32).unwrap(),
            "r"
        );
        assert_eq!(
            sig.s.to_be_bytes_padded(32).unwrap(),
            expect_s.to_be_bytes_padded(32).unwrap(),
            "s"
        );
        assert_eq!(pk.verify(DigestId::Sha256, msg, &sig), Ok(()));
    }

    /// Key generation + random-nonce sign/verify roundtrip.
    #[test]
    fn generate_sign_verify_roundtrip() {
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
        let mut rng = CounterRng(0x0123_4567_89ab_cdef);
        let params = DsaParams::dsa_2048_256();
        let key = DsaPrivateKey::generate(params.clone(), &mut rng).unwrap();
        assert!(!key.y.is_zero());
        assert!(key.x.lt(&params.q) && !key.x.is_zero());
        assert_eq!(key.params(), &params);

        let key_rt = DsaPrivateKey::from_bytes(params.clone(), &key.to_bytes()).unwrap();
        assert_eq!(key, key_rt);

        let pk = key.public_key();
        assert_eq!(pk.params(), &params);

        let msg = b"dsa sign/verify roundtrip";
        let sig = key.sign(DigestId::Sha256, msg, &mut rng).unwrap();
        assert_eq!(pk.verify(DigestId::Sha256, msg, &sig), Ok(()));
        assert_eq!(
            pk.verify(DigestId::Sha256, b"other", &sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // Tampered signature components must fail.
        let mut bad_r = sig.r.add(&Bn::one()).modulus(&params.q);
        if bad_r.is_zero() {
            bad_r = Bn::one();
        }
        let bad_sig = DsaSignature::from_bn(bad_r, sig.s.clone()).unwrap();
        assert_eq!(
            pk.verify(DigestId::Sha256, msg, &bad_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    /// r or s outside [1, q-1], malformed DER signatures, and invalid public keys are rejected.
    #[test]
    fn reject_out_of_range_rs_and_public_keys() {
        let params = DsaParams::dsa_2048_256();
        let pk = DsaPublicKey::from_bn(params.clone(), params.g.clone()).unwrap();

        assert_eq!(
            DsaSignature::from_components(&[], &[1]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::InvalidEncoding)
        );
        assert_eq!(
            DsaSignature::from_components(&[1], &[]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::InvalidEncoding)
        );
        assert_eq!(
            DsaSignature::from_components(&[0], &[1]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            DsaSignature::from_components(&[1], &[0]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );

        // Negative DER parsing: empty, zero r, zero s, negative int, non-minimal leading zero, trailing byte.
        assert_eq!(
            DsaSignature::from_der(&[]).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::UnexpectedTag)
        );
        assert_eq!(
            DsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            DsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00]).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
        assert_eq!(
            DsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidInteger)
        );
        assert_eq!(
            DsaSignature::from_der(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01])
                .unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::NonCanonical)
        );
        assert_eq!(
            DsaSignature::from_der(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00])
                .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::TrailingData)
        );

        let sig_r_eq_q = DsaSignature::from_bn(params.q.clone(), Bn::one()).unwrap();
        let sig_s_eq_q = DsaSignature::from_bn(Bn::one(), params.q.clone()).unwrap();
        assert_eq!(
            pk.verify(DigestId::Sha256, b"m", &sig_r_eq_q),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            pk.verify(DigestId::Sha256, b"m", &sig_s_eq_q),
            Err(CryptoError::AuthenticationFailed)
        );

        for bad_y in [&[][..], &[0][..], &[1][..], &params.p_bytes()[..]] {
            assert_eq!(
                DsaPublicKey::from_bytes(params.clone(), bad_y).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
        }
    }

    /// The full FIPS 186-4 A.1.2.1.2 parameter generation (release-mode
    /// cost ~1s; slow in debug builds, so it is ignored by default).
    #[cfg(feature = "alloc")]
    #[test]
    #[ignore = "slow parameter generation; run explicitly (fast under --release)"]
    fn generate_params_2048_256() {
        struct R(u64);
        impl CryptoRng for R {
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
                for b in out.iter_mut() {
                    self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (self.0 >> 33) as u8;
                }
                Ok(())
            }
        }
        let mut rng = R(0x1234_5678_9abc_def0);
        let params = DsaParams::generate(2048, 256, &mut rng).unwrap();
        assert_eq!(params.p.bit_len(), 2048);
        assert_eq!(params.q.bit_len(), 256);
        // g^q mod p == 1 and keygen + sign/verify roundtrip.
        assert!(params.g.mod_pow(&params.q, &params.p).unwrap().is_one());
        let mut rng2 = R(42);
        let key = DsaPrivateKey::generate(params, &mut rng2).unwrap();
        let sig = key
            .sign(DigestId::Sha256, b"paramgen test", &mut rng2)
            .unwrap();
        assert_eq!(
            key.public_key()
                .verify(DigestId::Sha256, b"paramgen test", &sig),
            Ok(())
        );
    }

    /// (p, q, g) produced by `generate_params` and validated for
    /// interoperability with the OpenSSL CLI (`genpkey -paramfile` +
    /// `dgst -sha256 -sign`; signature verified both ways).
    #[cfg(feature = "alloc")]
    #[test]
    fn generated_params_openssl_interop() {
        let params = DsaParams {
            p: test_bn_hex("96c36601a5520e45232bd00f0d8357dc063bcc7530cdaea452401dea63a3a5e5ac13a99a5736e320d0c2707e24d9a0608a824918c13b7e48006d1cc13bd0e6e00c23dd362276ac26bb192c6b49455b6cdf75244899ee1356da0f70b0c7e9b73f17fd2380a84f2b6b9fbc4982e459fb1bdfe98aa8fe2e246523da79264516737683900dab66f301695704ab6dc0cc7e2e18b4227e74e8e78fbbb9367d55d6111a90b56154a1c341649d530bad1fe7a5dd37a8dce61e767df71ee6617e7ebf0a7f4409a94d4d64066373617ef80ed2229310df5e0816d1bbcad8dde3c27c4085404c2100e59f6aa1ee2a0daa696e9627384adbd77344c7b13c2c8e29ea538e5abd"),
            q: test_bn_hex("8082a1d5f41d1949afb40ebf7f6dc923ddd26f48f09793035d5d78af1c81a49f"),
            g: test_bn_hex("2900a173f3a3c72c8880b565b726931135ecabf8f4b372e5549870b01d94759ee263d7e731f1007d856b764d8219eae50ced10b82ab187a862b82d3e8c076ce3334426179de864c29c18c7243d8f36e65b694928b44d0af963da5b67b2098f336352b5afbe3c48e0ceba69907ef154b86110034c8160d2bb3a1df72cb0a39bb4f9c9f5027e741b634601ce9ab60d76d22a4aecbea43f03726396aad454f25ce31a6761c72990bf5edc33e4e2bfb76ca7bfce728e2f249c59487c0b744cbe33288331e8b1285c9948ce8f221c80218a58b8c056eda76ebbc0e8b0037656e37f2286cd8cf7b538e08b9c75f79c9a7497aba9be673b0faa38f42fa8eb6395c6882a"),
        };
        assert_eq!(params.p.bit_len(), 2048);
        assert!(params.g.mod_pow(&params.q, &params.p).unwrap().is_one());
        assert!(DsaPrivateKey::generate(params, &mut test_rng()).is_ok());
    }

    #[cfg(feature = "alloc")]
    fn test_rng() -> impl CryptoRng {
        struct R(u64);
        impl CryptoRng for R {
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
                for b in out.iter_mut() {
                    self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (self.0 >> 33) as u8;
                }
                Ok(())
            }
        }
        R(7)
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
    fn broken_rng_returns_error_on_keygen_and_sign() {
        let params = DsaParams::dsa_2048_256();
        let keygen_err = CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar);
        let sign_err = CryptoError::SigningFailed("dsa: failed to sample nonce");

        for bad_byte in [0x00u8, 0xffu8] {
            let mut rng = StagedRng {
                invalid_draws: 128,
                invalid_byte: bad_byte,
                valid_byte: 0x01,
                calls: 0,
            };
            assert_eq!(
                DsaPrivateKey::generate(params.clone(), &mut rng).unwrap_err(),
                keygen_err
            );
            assert_eq!(rng.calls, 128);
        }

        // Boundary: 127 invalid draws followed by a valid draw on attempt 128 succeeds.
        let mut boundary_gen = StagedRng {
            invalid_draws: 127,
            invalid_byte: 0x00,
            valid_byte: 0x01,
            calls: 0,
        };
        let key = DsaPrivateKey::generate(params, &mut boundary_gen).unwrap();
        assert_eq!(boundary_gen.calls, 128);

        for bad_byte in [0x00u8, 0xffu8] {
            let mut rng = StagedRng {
                invalid_draws: 128,
                invalid_byte: bad_byte,
                valid_byte: 0x01,
                calls: 0,
            };
            assert_eq!(
                key.sign(DigestId::Sha256, b"msg", &mut rng).unwrap_err(),
                sign_err
            );
            assert_eq!(rng.calls, 128);
        }

        let mut boundary_sign = StagedRng {
            invalid_draws: 127,
            invalid_byte: 0x00,
            valid_byte: 0x01,
            calls: 0,
        };
        let sig = key
            .sign(DigestId::Sha256, b"msg", &mut boundary_sign)
            .unwrap();
        assert_eq!(boundary_sign.calls, 128);
        assert_eq!(
            key.public_key().verify(DigestId::Sha256, b"msg", &sig),
            Ok(())
        );
    }

    #[test]
    fn private_key_debug_redacts_x_and_zeroize_clears_x() {
        assert!(core::mem::needs_drop::<DsaPrivateKey>());
        let params = DsaParams::dsa_2048_256();
        let x = test_bn_hex("69C7548C21D0DFEA6B9A51C9EAD4E27C33D3B3F180316E5BCAB92C933F0E4DBC");
        let y = params.g.mod_pow_odd_consttime(&x, &params.p).unwrap();
        let mut key = DsaPrivateKey::from_bn(params.clone(), x.clone(), y.clone()).unwrap();

        let formatted = alloc::format!("{key:?}");
        let expected =
            alloc::format!("DsaPrivateKey {{ params: {params:?}, x: \"<redacted>\", y: {y:?} }}");
        assert_eq!(formatted, expected);
        for &limb in &x.limbs {
            assert!(!formatted.contains(&alloc::format!("{limb}")));
            assert!(!formatted.contains(&alloc::format!("{limb:x}")));
        }

        assert!(!key.x.is_zero());
        key.zeroize_secrets();
        assert!(key.x.is_zero());
    }

    #[test]
    fn sign_rejects_invalid_private_key_range() {
        let params = DsaParams::dsa_2048_256();
        let q = &params.q;
        let expected_err = CryptoError::InvalidKey(crate::error::KeyError::OutOfRange);

        // Same-limb-count x > q where low limbs are smaller than q's low limbs
        // (tests multi-limb borrow cancellation in ct_in_range_1_to).
        let x_same_width_gt_q =
            test_bn_hex("FF00000000000000000000000000000000000000000000000000000000000000");
        assert_eq!(x_same_width_gt_q.limbs.len(), q.limbs.len());
        assert!(x_same_width_gt_q.limbs[0] < q.limbs[0]);
        assert!(q.lt(&x_same_width_gt_q));

        let invalid_keys = [
            Bn::zero(),
            q.clone(),
            q.add(&Bn::one()),
            x_same_width_gt_q,
            q.add(q),
            q.mul(&Bn::from_u64(3)),
        ];
        for bad_x in invalid_keys {
            assert_eq!(
                DsaPrivateKey::from_bytes(params.clone(), &bad_x.to_be_bytes()).unwrap_err(),
                expected_err
            );
            assert_eq!(
                DsaPrivateKey::from_bn(params.clone(), bad_x.clone(), params.g.clone())
                    .unwrap_err(),
                expected_err
            );
            let key = DsaPrivateKey {
                params: params.clone(),
                x: bad_x,
                y: params.g.clone(),
            };
            let mut rng = FixedK {
                k: Bn::from_u64(7).to_be_bytes_padded(32).unwrap(),
                used: false,
            };
            assert_eq!(
                key.sign(DigestId::Sha256, b"msg", &mut rng).unwrap_err(),
                expected_err
            );
            assert!(!rng.used, "invalid key must fail before polling RNG");
        }
    }

    #[test]
    fn sign_wraparound_boundary_and_zero_s_retry() {
        struct SequenceRng {
            draws: Vec<Vec<u8>>,
            idx: usize,
        }
        impl CryptoRng for SequenceRng {
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
                let src = &self.draws[self.idx];
                self.idx += 1;
                out.fill(0);
                let pad = out.len() - src.len();
                out[pad..].copy_from_slice(src);
                Ok(())
            }
        }

        let params = DsaParams::dsa_2048_256();
        let p = &params.p;
        let q = &params.q;
        let q_minus_1 = q.sub(&Bn::one()).unwrap();
        let msg = b"dsa constant-time scalar regression";
        let h = hash_to_int(&digest(DigestId::Sha256, msg), q);
        assert!(!h.is_zero() && h.lt(q));

        // Pick k = 2 and compute r so we can construct exact boundary private keys:
        //  1) h + x*r == q - 1         (no wrap in add_mod_consttime)
        //  2) h + x*r == q + 1 < 2^256 (wrap with carry == 0, borrow == 0)
        //  3) h + x*r == h + q - 1 >= 2^256 (wrap with carry == 1)
        //  4) boundary keys x = 1, x = q - 1 with boundary nonces k = 1, k = q - 1
        let k_ref = Bn::from_u64(2);
        let r_ref = params.g.mod_pow(&k_ref, p).unwrap().modulus(q);
        let r_ref_inv = r_ref.mod_inverse(q).unwrap();

        let x_nowrap = q_minus_1.sub(&h).unwrap().modmul(&r_ref_inv, q);
        let x_wrap_nocarry = q
            .sub(&h)
            .unwrap()
            .add(&Bn::one())
            .modulus(q)
            .modmul(&r_ref_inv, q);
        let x_wrap_carry = q_minus_1.modmul(&r_ref_inv, q);
        assert!(
            h.add(&q_minus_1).limbs.len() > q.limbs.len(),
            "test message hash must satisfy h + (q - 1) >= 2^256"
        );

        let mut saw_nowrap = false;
        let mut saw_wrap_nocarry = false;
        let mut saw_wrap_carry = false;

        for (x, k) in [
            (x_nowrap, k_ref.clone()),
            (x_wrap_nocarry, k_ref.clone()),
            (x_wrap_carry, k_ref.clone()),
            (Bn::one(), Bn::one()),
            (q_minus_1.clone(), q_minus_1.clone()),
        ] {
            let y = params.g.mod_pow(&x, p).unwrap();
            let key = DsaPrivateKey::from_bn(params.clone(), x.clone(), y).unwrap();
            let pk = key.public_key();
            let mut rng = FixedK {
                k: k.to_be_bytes_padded(32).unwrap(),
                used: false,
            };
            let sig = key.sign(DigestId::Sha256, msg, &mut rng).unwrap();

            let expect_r = params.g.mod_pow(&k, p).unwrap().modulus(q);
            let xr = x.modmul(&expect_r, q);
            let sum = h.add(&xr);
            if sum.lt(q) {
                saw_nowrap = true;
            } else if sum.limbs.len() == q.limbs.len() {
                saw_wrap_nocarry = true;
            } else {
                saw_wrap_carry = true;
            }
            let expect_s = k.mod_inverse(q).unwrap().modmul(&sum.modulus(q), q);
            assert_eq!(sig.r, expect_r);
            assert_eq!(sig.s, expect_s);
            assert_eq!(pk.verify(DigestId::Sha256, msg, &sig), Ok(()));
            assert_eq!(
                pk.verify(DigestId::Sha256, b"tampered", &sig),
                Err(CryptoError::AuthenticationFailed)
            );
        }
        assert!(saw_nowrap, "expected h + xr < q no-wrap case");
        assert!(saw_wrap_nocarry, "expected q <= h + xr < 2^256 wrap case");
        assert!(saw_wrap_carry, "expected h + xr >= 2^256 carry wrap case");

        // Exact upper-boundary nonce k == q must be rejected by sample_k, followed
        // by exact h + x*r == q => s == 0 retry, finally succeeding on k_second.
        let x_zero_s = q.sub(&h).unwrap().modmul(&r_ref_inv, q);
        let y_zero_s = params.g.mod_pow(&x_zero_s, p).unwrap();
        let key_zero_s = DsaPrivateKey::from_bn(params.clone(), x_zero_s, y_zero_s).unwrap();
        let k_second = Bn::from_u64(3);
        let mut seq_rng = SequenceRng {
            draws: alloc::vec![
                q.to_be_bytes_padded(32).unwrap(),
                k_ref.to_be_bytes_padded(32).unwrap(),
                k_second.to_be_bytes_padded(32).unwrap(),
            ],
            idx: 0,
        };
        let sig2 = key_zero_s
            .sign(DigestId::Sha256, msg, &mut seq_rng)
            .unwrap();
        assert_eq!(
            seq_rng.idx, 3,
            "must reject k == q in sample_k and skip s == 0 nonce before succeeding"
        );
        let expect_r2 = params.g.mod_pow(&k_second, p).unwrap().modulus(q);
        let expect_s2 = k_second
            .mod_inverse(q)
            .unwrap()
            .modmul(&h.add(&key_zero_s.x.modmul(&expect_r2, q)).modulus(q), q);
        assert_eq!(sig2.r, expect_r2);
        assert_eq!(sig2.s, expect_s2);
        assert_eq!(
            key_zero_s.public_key().verify(DigestId::Sha256, msg, &sig2),
            Ok(())
        );

        // Retry exhaustion: 128 consecutive s == 0 nonces must return the outer sign error.
        struct RepeatingRng {
            draw: Vec<u8>,
            calls: usize,
        }
        impl CryptoRng for RepeatingRng {
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
                self.calls += 1;
                out.fill(0);
                let pad = out.len() - self.draw.len();
                out[pad..].copy_from_slice(&self.draw);
                Ok(())
            }
        }
        let mut repeat_zero_s = RepeatingRng {
            draw: k_ref.to_be_bytes_padded(32).unwrap(),
            calls: 0,
        };
        assert_eq!(
            key_zero_s
                .sign(DigestId::Sha256, msg, &mut repeat_zero_s)
                .unwrap_err(),
            CryptoError::SigningFailed("dsa: failed to produce signature")
        );
        assert_eq!(repeat_zero_s.calls, 128);
    }
}
