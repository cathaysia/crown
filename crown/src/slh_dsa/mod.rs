//! SLH-DSA (FIPS 205) stateless hash-based signatures.
//!
//! SLH-DSA is the NIST-standardized variant of SPHINCS+. Security relies only
//! on the collision resistance of the underlying hash function, and keys are
//! tiny compared to ML-DSA — at the cost of large signatures and relatively
//! slow signing.
//!
//! Twelve parameter sets are supported (FIPS 205 Table 2): the SHA2 family
//! ([`SlhDsaVariant::Sha2_128s`], …) and the SHAKE family
//! ([`SlhDsaVariant::Shake_128s`], …), each in a small-signature (`s`) and a
//! fast-signing (`f`) flavour at security categories 1, 3 and 5.
//!
//! # Example
//!
//! ```
//! use crown::slh_dsa::{SlhDsaPrivateKey, SlhDsaVariant};
//!
//! let seed = [0x2au8; 48]; // 3n bytes of entropy
//! let sk = SlhDsaPrivateKey::from_seed(SlhDsaVariant::Sha2_128f, &seed).unwrap();
//! let pk = sk.public_key();
//! let sig = sk.sign(b"hello", b"ctx", false).unwrap();
//! pk.verify(b"hello", b"ctx", &sig, false).unwrap();
//! ```
//!
//! # Message encoding
//!
//! With `prehash = false` the pure SLH-DSA encoding of FIPS 205 Algorithm 22
//! is used: `M' = 0x00 || len(ctx) || ctx || M`. With `prehash = true` the
//! HashSLH-DSA encoding of Algorithm 23 is used:
//! `M' = 0x01 || len(ctx) || ctx || OID || PH(M)`, where `PH` is chosen to
//! match the security category of the parameter set (SHA-256 / SHAKE128 for
//! category 1, SHA-512 / SHAKE256 for categories 3 and 5).

mod adrs;
mod fors;
mod hash;
mod ht;
mod params;
mod wots;
mod xmss;

#[cfg(test)]
mod tests;

pub use params::SlhDsaVariant;

use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::constant_time_eq;

use adrs::{Adrs, TYPE_FORS_TREE};
use params::{Params, MAX_N};

/// Maximum length of the context string `ctx` (FIPS 205 Algorithms 22–25).
pub const MAX_CONTEXT_STRING_LEN: usize = 255;

/// An SLH-DSA public key.
///
/// The wire format is `PK.seed || PK.root`, `2n` bytes (FIPS 205 Figure 16).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SlhDsaPublicKey {
    variant: SlhDsaVariant,
    bytes: Vec<u8>,
}

impl AsRef<[u8]> for SlhDsaPublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// An SLH-DSA private key.
///
/// The wire format is `SK.seed || SK.prf || PK.seed || PK.root`, `4n` bytes
/// (FIPS 205 Figure 15). The public components are stored inside the private
/// key because `PK.root` cannot be recomputed without them.
#[derive(Clone)]
pub struct SlhDsaPrivateKey {
    variant: SlhDsaVariant,
    bytes: Vec<u8>,
}

impl PartialEq for SlhDsaPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.variant == other.variant && constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for SlhDsaPrivateKey {}

impl core::fmt::Debug for SlhDsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlhDsaPrivateKey")
            .field("variant", &self.variant)
            .finish_non_exhaustive()
    }
}

impl Drop for SlhDsaPrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for SlhDsaPrivateKey {}

impl SlhDsaPublicKey {
    /// Construct a public key from its `2n`-byte encoding.
    pub fn from_bytes(variant: SlhDsaVariant, bytes: &[u8]) -> CryptoResult<Self> {
        let n = variant.params().n;
        if bytes.len() != 2 * n {
            return Err(CryptoError::InvalidKeySize {
                expected: "twice the SLH-DSA parameter n",
                actual: bytes.len(),
            });
        }
        Ok(Self {
            variant,
            bytes: bytes.to_vec(),
        })
    }

    /// Borrow the `2n`-byte encoding `PK.seed || PK.root`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The `2n`-byte encoding `PK.seed || PK.root`.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Parameter set of this key.
    pub const fn variant(&self) -> SlhDsaVariant {
        self.variant
    }

    fn pk_seed(&self) -> &[u8] {
        let n = self.variant.params().n;
        &self.bytes[..n]
    }

    fn pk_root(&self) -> &[u8] {
        let n = self.variant.params().n;
        &self.bytes[n..]
    }

    /// Verify an SLH-DSA signature (FIPS 205 Algorithms 24 and 25).
    ///
    /// # Errors
    ///
    /// Returns `Ok(())` when the signature is valid,
    /// `Err(CryptoError::AuthenticationFailed)` when verification fails
    /// (including wrong-length signatures), and `Err(CryptoError::InvalidLength)`
    /// when `ctx` exceeds [`MAX_CONTEXT_STRING_LEN`].
    pub fn verify(
        &self,
        message: &[u8],
        ctx: &[u8],
        sig: &[u8],
        prehash: bool,
    ) -> CryptoResult<()> {
        if ctx.len() > MAX_CONTEXT_STRING_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let p = self.variant.params();
        if sig.len() != p.sig_len {
            return Err(CryptoError::AuthenticationFailed);
        }
        let m_prime = encode_message(p, message, ctx, prehash)?;
        if verify_internal(p, self, &m_prime, sig) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

impl SlhDsaPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.bytes.zeroize();
    }

    /// Generate a random SLH-DSA private key using `rng`.
    ///
    /// Draws `3n` bytes of entropy (`SK.seed || SK.prf || PK.seed`) from `rng`
    /// and delegates to [`Self::from_seed`].
    pub fn generate(
        variant: SlhDsaVariant,
        rng: &mut impl crate::rng::CryptoRng,
    ) -> CryptoResult<Self> {
        let seed_len = 3 * variant.params().n;
        let mut seed = Zeroizing::new([0u8; 3 * MAX_N]);
        rng.try_fill_bytes(&mut seed[..seed_len])?;
        Self::from_seed(variant, &seed[..seed_len])
    }

    /// Generate an SLH-DSA private key from deterministic entropy (FIPS 205
    /// Algorithm 21).
    ///
    /// `seed` supplies `SK.seed || SK.prf || PK.seed` and must be exactly `3n`
    /// bytes long: 48 bytes for the 128-bit sets, 72 for 192-bit, 96 for
    /// 256-bit. The public key root is derived from these seeds by hashing the
    /// top XMSS tree of the hypertree.
    pub fn from_seed(variant: SlhDsaVariant, seed: &[u8]) -> CryptoResult<Self> {
        let p = variant.params();
        let n = p.n;
        if seed.len() != 3 * n {
            return Err(CryptoError::InvalidKeySize {
                expected: "three times the SLH-DSA parameter n",
                actual: seed.len(),
            });
        }
        let sk_seed = &seed[..n];
        let sk_prf = &seed[n..2 * n];
        let pk_seed = &seed[2 * n..3 * n];

        // PK.root = xmss_node(0, h') at layer d-1 (Algorithm 18 / Algorithm 21).
        let mut adrs = Adrs::new(!p.is_shake);
        adrs.zero();
        adrs.set_layer_address(p.d - 1);
        let mut pk_root = [0u8; MAX_N];
        xmss::xmss_node(p, sk_seed, 0, p.hm, pk_seed, &mut adrs, &mut pk_root);

        let mut sk_bytes = Vec::with_capacity(4 * n);
        sk_bytes.extend_from_slice(sk_seed);
        sk_bytes.extend_from_slice(sk_prf);
        sk_bytes.extend_from_slice(pk_seed);
        sk_bytes.extend_from_slice(&pk_root[..n]);

        Ok(Self {
            variant,
            bytes: sk_bytes,
        })
    }

    /// Construct a private key from its `4n`-byte encoding
    /// `SK.seed || SK.prf || PK.seed || PK.root`.
    pub fn from_bytes(variant: SlhDsaVariant, bytes: &[u8]) -> CryptoResult<Self> {
        let n = variant.params().n;
        if bytes.len() != 4 * n {
            return Err(CryptoError::InvalidKeySize {
                expected: "four times the SLH-DSA parameter n",
                actual: bytes.len(),
            });
        }
        Ok(Self {
            variant,
            bytes: bytes.to_vec(),
        })
    }

    /// Borrow the `4n`-byte encoding `SK.seed || SK.prf || PK.seed || PK.root`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The `4n`-byte encoding `SK.seed || SK.prf || PK.seed || PK.root`.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Parameter set of this key.
    pub const fn variant(&self) -> SlhDsaVariant {
        self.variant
    }

    fn sk_seed(&self) -> &[u8] {
        let n = self.variant.params().n;
        &self.bytes[..n]
    }

    fn sk_prf(&self) -> &[u8] {
        let n = self.variant.params().n;
        &self.bytes[n..2 * n]
    }

    fn pk_seed(&self) -> &[u8] {
        let n = self.variant.params().n;
        &self.bytes[2 * n..3 * n]
    }

    fn pk_root(&self) -> &[u8] {
        let n = self.variant.params().n;
        &self.bytes[3 * n..]
    }

    /// The public key corresponding to this private key.
    #[must_use]
    pub fn public_key(&self) -> SlhDsaPublicKey {
        let n = self.variant.params().n;
        SlhDsaPublicKey {
            variant: self.variant,
            bytes: self.bytes[2 * n..].to_vec(),
        }
    }

    /// Sign a message with SLH-DSA (FIPS 205 Algorithms 22 and 23).
    ///
    /// * `ctx` — context string, at most 255 bytes; may be empty.
    /// * `prehash` — `false` for pure SLH-DSA (Algorithm 22), `true` for
    ///   HashSLH-DSA (Algorithm 23) where `PH(M)` is taken with the hash that
    ///   matches the parameter set's security category.
    ///
    /// Signing is deterministic: the optional randomness is set to `PK.seed`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] when `ctx` is longer than 255 bytes.
    #[must_use = "result must be used"]
    pub fn sign(&self, message: &[u8], ctx: &[u8], prehash: bool) -> CryptoResult<Vec<u8>> {
        let p = self.variant.params();
        let m_prime = encode_message(p, message, ctx, prehash)?;
        Ok(sign_internal(p, self, &m_prime, self.pk_seed()))
    }

    /// Sign a message in FIPS 205 §10.2 hedged mode, drawing `n` bytes of fresh
    /// randomness (`addrnd`) from `rng` so each signature uses fresh PRF
    /// randomization.
    ///
    /// Uses pure SLH-DSA message encoding (`prehash = false`). Signatures are
    /// verified with [`SlhDsaPublicKey::verify`] with `prehash = false`.
    ///
    /// # Errors
    ///
    /// Returns an error if `ctx` is longer than 255 bytes or `rng` fails.
    #[must_use = "result must be used"]
    pub fn sign_hedged(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut impl crate::rng::CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        let p = self.variant.params();
        let m_prime = encode_message(p, msg, ctx, false)?;
        let mut opt_rand = Zeroizing::new([0u8; MAX_N]);
        rng.try_fill_bytes(&mut opt_rand[..p.n])?;
        Ok(sign_internal(p, self, &m_prime, &opt_rand[..p.n]))
    }
}

/// Hash function identifiers for the HashSLH-DSA (prehash) encoding.
enum PrehashId {
    Sha256,
    Sha512,
    Shake128,
    Shake256,
}

impl PrehashId {
    /// DER OID encoding including tag and length (FIPS 205 Algorithm 23).
    fn oid(&self) -> &'static [u8] {
        match self {
            PrehashId::Sha256 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
            ],
            PrehashId::Sha512 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
            ],
            PrehashId::Shake128 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b,
            ],
            PrehashId::Shake256 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
            ],
        }
    }
}

fn prehash_id(p: &Params) -> PrehashId {
    if p.is_shake {
        if p.n == 16 {
            PrehashId::Shake128
        } else {
            PrehashId::Shake256
        }
    } else if p.n == 16 {
        PrehashId::Sha256
    } else {
        PrehashId::Sha512
    }
}

/// PH(M) for the prehash encoding: 32 bytes for category 1, 64 for 3 and 5.
fn prehash_digest(p: &Params, msg: &[u8]) -> Vec<u8> {
    use crate::core::{ExtendableOutput, Update, XofReader};
    use crate::hash::{sha256, sha512};
    match prehash_id(p) {
        PrehashId::Sha256 => sha256::sum256(msg).to_vec(),
        PrehashId::Sha512 => sha512::sum512(msg).to_vec(),
        PrehashId::Shake128 => {
            let mut x = crate::hash::sha3::new_shake128();
            x.update(msg);
            x.finalize_xof().squeeze_array::<32>().to_vec()
        }
        PrehashId::Shake256 => {
            let mut x = crate::hash::sha3::new_shake256();
            x.update(msg);
            x.finalize_xof().squeeze_array::<64>().to_vec()
        }
    }
}

/// Build M' (FIPS 205 Algorithms 22 and 23).
fn encode_message(p: &Params, msg: &[u8], ctx: &[u8], prehash: bool) -> CryptoResult<Vec<u8>> {
    if ctx.len() > MAX_CONTEXT_STRING_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut out = Vec::with_capacity(2 + ctx.len() + msg.len() + 74);
    if prehash {
        out.push(0x01);
        out.push(ctx.len() as u8);
        out.extend_from_slice(ctx);
        out.extend_from_slice(prehash_id(p).oid());
        out.extend_from_slice(&prehash_digest(p, msg));
    } else {
        out.push(0x00);
        out.push(ctx.len() as u8);
        out.extend_from_slice(ctx);
        out.extend_from_slice(msg);
    }
    Ok(out)
}

/// Split the trailing `m - md_len` digest bytes into tree and leaf indices
/// (FIPS 205 Algorithm 19, steps 7–10).
fn tree_and_leaf_ids(p: &Params, digest_tail: &[u8]) -> (u64, u32) {
    let tree_id_len = (p.h - p.hm).div_ceil(8) as usize;
    let leaf_id_len = p.hm.div_ceil(8) as usize;
    let mut tree_id: u64 = 0;
    for &b in &digest_tail[..tree_id_len] {
        tree_id = (tree_id << 8) + b as u64;
    }
    tree_id &= u64::MAX >> (64 - (p.h - p.hm));
    let mut leaf_id: u64 = 0;
    for &b in &digest_tail[tree_id_len..tree_id_len + leaf_id_len] {
        leaf_id = (leaf_id << 8) + b as u64;
    }
    leaf_id &= (1u64 << p.hm) - 1;
    (tree_id, leaf_id as u32)
}

/// FIPS 205 Algorithm 19 `slh_sign_internal(M', SK, addrnd)`.
fn sign_internal(p: &Params, sk: &SlhDsaPrivateKey, m_prime: &[u8], opt_rand: &[u8]) -> Vec<u8> {
    let n = p.n;
    debug_assert_eq!(opt_rand.len(), n);
    let md_len = p.md_len();
    let pk_seed = sk.pk_seed();
    let sk_seed = sk.sk_seed();

    let mut sig = vec![0u8; p.sig_len];

    // R = PRF_msg(SK.prf, opt_rand, M')
    let mut r = [0u8; MAX_N];
    hash::prf_msg(p, sk.sk_prf(), opt_rand, m_prime, &mut r[..n]);
    sig[..n].copy_from_slice(&r[..n]);

    // M_digest = H_msg(R, PK.seed, PK.root, M')
    let mut digest = [0u8; 49]; // max m across the parameter sets
    hash::h_msg(
        p,
        &r[..n],
        pk_seed,
        sk.pk_root(),
        m_prime,
        &mut digest[..p.m],
    );

    let (tree_id, leaf_id) = tree_and_leaf_ids(p, &digest[md_len..p.m]);

    // FORS tree address (Algorithm 19, steps 11–13).
    let mut adrs = Adrs::new(!p.is_shake);
    adrs.zero();
    adrs.set_tree_address(tree_id);
    adrs.set_type_and_clear(TYPE_FORS_TREE);
    adrs.set_keypair_address(leaf_id);

    let off = fors::fors_sign(
        p,
        &digest[..md_len],
        sk_seed,
        pk_seed,
        &mut adrs,
        &mut sig,
        n,
    );

    // Recover the FORS public key from the signature just produced and sign
    // it with the hypertree (Algorithm 19, steps 14–16).
    let mut pk_fors = [0u8; MAX_N];
    fors::fors_pk_from_sig(
        p,
        &sig,
        n,
        &digest[..md_len],
        pk_seed,
        &mut adrs,
        &mut pk_fors,
    );
    ht::ht_sign(
        p,
        &pk_fors[..n],
        sk_seed,
        pk_seed,
        tree_id,
        leaf_id,
        &mut sig,
        off,
    );
    sig
}

/// FIPS 205 Algorithm 20 `slh_verify_internal`.
fn verify_internal(p: &Params, pk: &SlhDsaPublicKey, m_prime: &[u8], sig: &[u8]) -> bool {
    let n = p.n;
    if sig.len() != p.sig_len {
        return false;
    }
    let md_len = p.md_len();
    let pk_seed = pk.pk_seed();

    let r = &sig[..n];
    let mut digest = [0u8; 49];
    hash::h_msg(p, r, pk_seed, pk.pk_root(), m_prime, &mut digest[..p.m]);
    let (tree_id, leaf_id) = tree_and_leaf_ids(p, &digest[md_len..p.m]);

    let mut adrs = Adrs::new(!p.is_shake);
    adrs.zero();
    adrs.set_tree_address(tree_id);
    adrs.set_type_and_clear(TYPE_FORS_TREE);
    adrs.set_keypair_address(leaf_id);

    let mut pk_fors = [0u8; MAX_N];
    let off = fors::fors_pk_from_sig(
        p,
        sig,
        n,
        &digest[..md_len],
        pk_seed,
        &mut adrs,
        &mut pk_fors,
    );

    let done = ht::ht_verify(
        p,
        &pk_fors[..n],
        sig,
        off,
        pk_seed,
        tree_id,
        leaf_id,
        pk.pk_root(),
    );
    match done {
        Some(end) => end == sig.len(),
        None => false,
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use alloc::format;

    #[test]
    fn private_key_debug_is_redacted_and_zeroize_clears_bytes() {
        let seed = [0x2au8; 48];
        let mut sk = SlhDsaPrivateKey::from_seed(SlhDsaVariant::Sha2_128f, &seed).unwrap();
        let sk_clone = sk.clone();
        assert_eq!(sk, sk_clone);

        assert_eq!(
            format!("{sk:?}"),
            "SlhDsaPrivateKey { variant: Sha2_128f, .. }"
        );

        assert!(!sk.bytes.is_empty());
        sk.zeroize_secrets();
        assert!(sk.bytes.is_empty());
        assert_ne!(sk, sk_clone);
    }

    #[test]
    fn hedged_signing_and_as_bytes() {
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

        let seed = [0x3bu8; 48];
        let sk = SlhDsaPrivateKey::from_seed(SlhDsaVariant::Shake_128f, &seed).unwrap();
        let pk = sk.public_key();
        assert_eq!(sk.as_bytes(), sk.to_bytes());
        assert_eq!(pk.as_bytes(), pk.to_bytes());

        let mut rng = CounterRng(0x1234_5678_9abc_def0);
        let det = sk.sign(b"slh-dsa msg", b"ctx", false).unwrap();
        let hedged1 = sk.sign_hedged(b"slh-dsa msg", b"ctx", &mut rng).unwrap();
        let hedged2 = sk.sign_hedged(b"slh-dsa msg", b"ctx", &mut rng).unwrap();

        assert_ne!(hedged1, det);
        assert_ne!(hedged1, hedged2);
        pk.verify(b"slh-dsa msg", b"ctx", &hedged1, false).unwrap();
        pk.verify(b"slh-dsa msg", b"ctx", &hedged2, false).unwrap();
        assert!(pk.verify(b"wrong", b"ctx", &hedged1, false).is_err());
    }
}
