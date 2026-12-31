//! Ed25519 digital signatures (RFC 8032), ported from OpenSSL's
//! ed25519 operations in `crypto/ec/curve25519.c`
//! (`ossl_ed25519_sign`/`ossl_ed25519_verify`).
//!
//! Supports Pure Ed25519 ([`Ed25519PrivateKey::sign`] / [`Ed25519PublicKey::verify`] /
//! [`Ed25519PublicKey::verify_strict`] / [`verify_batch`]),
//! contextualized Ed25519ctx ([`Ed25519PrivateKey::sign_ctx`] /
//! [`Ed25519PublicKey::verify_ctx`] / [`Ed25519PublicKey::verify_ctx_strict`]),
//! and prehashed Ed25519ph ([`prehash`] / [`Ed25519PrivateKey::sign_ph`] /
//! [`Ed25519PublicKey::verify_ph`] / [`Ed25519PublicKey::verify_ph_strict`])
//! using the RFC 8032 §5.1 `dom2(phflag, context)` domain separator.
//!
//! Keys are represented by [`Ed25519PrivateKey`] and [`Ed25519PublicKey`]
//! (32 bytes each) and signatures by [`Ed25519Signature`] (64 bytes, `R || S`).
//!
//! ## Verification Modes
//!
//! - [`Ed25519PublicKey::verify`], [`Ed25519PublicKey::verify_ctx`], and
//!   [`Ed25519PublicKey::verify_ph`] match OpenSSL's RFC 8032 verification:
//!   they reject non-canonical `S >= L` and undecodable public keys, and check
//!   the cofactorless equation `[S]B - [k]A == R`, while allowing non-canonical
//!   public-key field encodings (`y >= p` or `-0`) and small-order torsion points.
//! - [`Ed25519PublicKey::verify_strict`], [`Ed25519PublicKey::verify_ctx_strict`],
//!   and [`Ed25519PublicKey::verify_ph_strict`] enforce strict consensus-safe
//!   verification matching `ed25519-dalek::VerifyingKey::verify_strict` and
//!   RFC 8032 §8.4: in addition to rejecting `S >= L`, they reject non-canonical
//!   point encodings (`y >= 2^255 - 19` or `-0` where `x == 0` with sign bit 1)
//!   and all 8 small-order torsion points (`[8]P == O`) for **both** the public
//!   key `A` and the signature component `R`, then check the cofactorless
//!   equation `[S]B == R + [k]A`.
//! - [`verify_batch`] performs zero-allocation randomized batch verification
//!   using the same strict per-item rules as [`Ed25519PublicKey::verify_strict`].

#[cfg(all(test, feature = "alloc"))]
mod tests;

#[cfg(crown_x86_64_asm_exp)]
pub(crate) mod asm;
mod fe;
mod ge;
mod sc;

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha512::new512;
use crate::hash::Hash;
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;
use zeroize::{Zeroize, Zeroizing};

/// Ed25519 signature size in bytes (64).
pub const SIGNATURE_SIZE: usize = 64;
/// Ed25519 compressed public key size in bytes (32).
pub const PUBLIC_KEY_SIZE: usize = 32;
/// Ed25519 secret key seed size in bytes (32).
pub const SECRET_KEY_SIZE: usize = 32;

/// SHA-512 prehash size used by Ed25519ph (RFC 8032 §5.1, PH(x) = SHA-512(x)).
pub const PREHASH_SIZE: usize = 64;

/// Maximum context length accepted by RFC 8032 §5.1 (Ed25519ctx / Ed25519ph).
pub const MAX_CONTEXT_SIZE: usize = 255;

/// RFC 8032 §5.1 `dom2` domain separator prefix.
const DOM2_PREFIX: &[u8] = b"SigEd25519 no Ed25519 collisions";

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    sha512_dom2(None, parts)
}

/// SHA-512 over optional `dom2(phflag, context)` followed by `parts`.
fn sha512_dom2(dom2: Option<(u8, &[u8])>, parts: &[&[u8]]) -> [u8; 64] {
    let mut h = new512();
    if let Some((phflag, context)) = dom2 {
        debug_assert!(context.len() <= MAX_CONTEXT_SIZE);
        let dom_len = [phflag, context.len() as u8];
        h.update(DOM2_PREFIX);
        h.update(&dom_len);
        h.update(context);
    }
    for part in parts {
        h.update(part);
    }
    h.finalize()
}

/// Clamp the first half of the SHA-512 of the secret key into the scalar.
fn clamp_az(az: &mut [u8; 32]) {
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;
}

/// SHA-512(msg) — the Ed25519ph prehash PH(M) (RFC 8032 §5.1).
pub fn prehash(msg: &[u8]) -> [u8; PREHASH_SIZE] {
    sha512(&[msg])
}

fn sign_with_dom2(
    secret: &[u8; SECRET_KEY_SIZE],
    msg: &[u8],
    dom2: Option<(u8, &[u8])>,
) -> Ed25519Signature {
    let hash = Zeroizing::new(sha512(&[secret]));
    let mut az = Zeroizing::new([0u8; 32]);
    az.copy_from_slice(&hash[..32]);
    clamp_az(&mut az);

    let public = ge::to_bytes(&ge::scalarmult_base(&az));

    // r = H(dom2 || az[32..] || msg) mod L
    let nonce = Zeroizing::new(sha512_dom2(dom2, &[&hash[32..64], msg]));
    let r = Zeroizing::new(sc::reduce_wide(&nonce));
    let r_bytes = ge::to_bytes(&ge::scalarmult_base(&r));

    // S = (r + H(dom2 || R || A || msg) * a) mod L
    let hram = sha512_dom2(dom2, &[&r_bytes, &public, msg]);
    let k = sc::reduce_wide(&hram);
    let s = sc::muladd(&k, &az, &r);

    let mut sig = [0u8; SIGNATURE_SIZE];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s);
    Ed25519Signature(sig)
}

fn verify_with_dom2(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    dom2: Option<(u8, &[u8])>,
) -> CryptoResult<()> {
    if let Some((_, context)) = dom2 {
        if context.len() > MAX_CONTEXT_SIZE {
            return Err(CryptoError::AuthenticationFailed);
        }
    }
    if !sc::is_canonical(sig[32..].try_into().unwrap()) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let Some(a_point) = ge::from_bytes(public) else {
        return Err(CryptoError::AuthenticationFailed);
    };
    // Negate A so the sum [S]B + [-k]A can reuse the ladder.
    let neg_a = ge::P3 {
        x: fe::neg(&a_point.x),
        y: a_point.y,
        z: a_point.z,
        t: fe::neg(&a_point.t),
    };

    // k = H(dom2 || R || A || msg) mod L
    let h = sha512_dom2(dom2, &[&sig[..32], public, msg]);
    let k = sc::reduce_wide(&h);

    let s = sig[32..].try_into().unwrap();
    let r_check = ge::add(&ge::scalarmult_base(s), &ge::scalarmult(&neg_a, &k));
    let r_bytes = ge::to_bytes(&r_check);

    if constant_time_eq(&r_bytes, &sig[..32]) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

fn verify_strict_with_dom2(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    dom2: Option<(u8, &[u8])>,
) -> CryptoResult<()> {
    if let Some((_, context)) = dom2 {
        if context.len() > MAX_CONTEXT_SIZE {
            return Err(CryptoError::AuthenticationFailed);
        }
    }
    let r_enc: &[u8; 32] = sig[..32].try_into().unwrap();
    let s: &[u8; 32] = sig[32..].try_into().unwrap();
    if !sc::is_canonical(s) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let Some(a_point) = ge::from_bytes_canonical(public).filter(|a| !a.is_small_order()) else {
        return Err(CryptoError::AuthenticationFailed);
    };
    if !ge::from_bytes_canonical(r_enc).is_some_and(|r| !r.is_small_order()) {
        return Err(CryptoError::AuthenticationFailed);
    }

    // Negate A so [S]B + [-k]A computes [S]B - [k]A.
    let neg_a = ge::P3 {
        x: fe::neg(&a_point.x),
        y: a_point.y,
        z: a_point.z,
        t: fe::neg(&a_point.t),
    };

    // k = H(dom2 || R || A || msg) mod L
    let h = sha512_dom2(dom2, &[r_enc, public, msg]);
    let k = sc::reduce_wide(&h);

    let r_check = ge::add(&ge::scalarmult_base(s), &ge::scalarmult(&neg_a, &k));
    let r_bytes = ge::to_bytes(&r_check);

    if constant_time_eq(&r_bytes, r_enc) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// Ed25519 signature (64-byte `R || S` encoding).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ed25519Signature([u8; SIGNATURE_SIZE]);

impl Ed25519Signature {
    /// Construct a signature from a 64-byte array.
    pub const fn from_bytes(bytes: [u8; SIGNATURE_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a signature from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr: [u8; SIGNATURE_SIZE] = bytes.try_into().map_err(|_| CryptoError::InvalidLength)?;
        Ok(Self(arr))
    }

    /// Borrow the raw 64-byte signature.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_SIZE] {
        &self.0
    }

    /// Copy the raw 64-byte signature.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_SIZE] {
        self.0
    }
}

impl From<[u8; SIGNATURE_SIZE]> for Ed25519Signature {
    fn from(bytes: [u8; SIGNATURE_SIZE]) -> Self {
        Self(bytes)
    }
}

impl From<Ed25519Signature> for [u8; SIGNATURE_SIZE] {
    fn from(sig: Ed25519Signature) -> Self {
        sig.0
    }
}

impl AsRef<[u8]> for Ed25519Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; SIGNATURE_SIZE]> for Ed25519Signature {
    fn as_ref(&self) -> &[u8; SIGNATURE_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Ed25519Signature {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Ed25519 public (verifying) key (32-byte compressed Edwards point).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ed25519PublicKey([u8; PUBLIC_KEY_SIZE]);

impl Ed25519PublicKey {
    /// Construct a public key from a 32-byte array.
    pub const fn from_bytes(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a public key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr: [u8; PUBLIC_KEY_SIZE] =
            bytes.try_into().map_err(|_| CryptoError::InvalidKeySize {
                expected: "32",
                actual: bytes.len(),
            })?;
        Ok(Self(arr))
    }

    /// Borrow the raw 32-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }

    /// Copy the raw 32-byte public key.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0
    }

    /// Verify `sig` over `msg` using OpenSSL-compatible RFC 8032 semantics.
    ///
    /// This rejects `S >= L` and undecodable public keys, then checks
    /// `[S]B - [k]A == R`.
    ///
    /// # Security
    ///
    /// Unlike [`Self::verify_strict`], this does **not** reject non-canonical
    /// encodings of `self` (`y >= p` or `-0`) or small-order torsion points.
    /// For consensus-critical or malleability-sensitive protocols, call
    /// [`Self::verify_strict`] or [`verify_batch`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AuthenticationFailed`]
    /// when the signature does not verify.
    pub fn verify(&self, msg: &[u8], sig: &Ed25519Signature) -> CryptoResult<()> {
        verify_with_dom2(&self.0, &sig.0, msg, None)
    }

    /// Strictly verify `sig` over `msg`.
    ///
    /// Unlike [`Self::verify`], which mirrors OpenSSL's RFC 8032 verifier,
    /// `verify_strict` enforces strict verification rules (matching
    /// `ed25519-dalek::VerifyingKey::verify_strict` and RFC 8032 §8.4) to defend
    /// against signature malleability and small-order key-substitution attacks:
    ///
    /// 1. Reject non-canonical scalars `S >= L`.
    /// 2. Reject non-canonical point encodings for both `self` (`A`) and
    ///    `sig[..32]` (`R`): `y` must be strictly less than `p = 2^255 - 19`, and
    ///    `-0` (`x == 0` with sign bit 1) is rejected.
    /// 3. Reject all 8 small-order torsion points (orders 1, 2, 4, and 8) for
    ///    both `A` and `R` by checking `[8]A != O` and `[8]R != O`.
    /// 4. Verify the cofactorless equation `[S]B == R + [k]A`.
    pub fn verify_strict(&self, msg: &[u8], sig: &Ed25519Signature) -> CryptoResult<()> {
        verify_strict_with_dom2(&self.0, &sig.0, msg, None)
    }

    /// Verify an Ed25519ctx signature over `msg` under `context`
    /// (`dom2(0, context)`). Returns [`CryptoError::AuthenticationFailed`] if
    /// invalid or if `context.len() > MAX_CONTEXT_SIZE`.
    pub fn verify_ctx(
        &self,
        msg: &[u8],
        context: &[u8],
        sig: &Ed25519Signature,
    ) -> CryptoResult<()> {
        verify_with_dom2(&self.0, &sig.0, msg, Some((0, context)))
    }

    /// Strictly verify an Ed25519ctx signature over `msg` under `context`
    /// (`dom2(0, context)`), enforcing the same strict rules as
    /// [`Self::verify_strict`]. Returns [`CryptoError::AuthenticationFailed`]
    /// if invalid or if `context.len() > MAX_CONTEXT_SIZE`.
    pub fn verify_ctx_strict(
        &self,
        msg: &[u8],
        context: &[u8],
        sig: &Ed25519Signature,
    ) -> CryptoResult<()> {
        verify_strict_with_dom2(&self.0, &sig.0, msg, Some((0, context)))
    }

    /// Verify an Ed25519ph signature over `prehashed` under `context`
    /// (`dom2(1, context)`). Returns [`CryptoError::AuthenticationFailed`] if
    /// invalid or if `context.len() > MAX_CONTEXT_SIZE`.
    pub fn verify_ph(
        &self,
        prehashed: &[u8; PREHASH_SIZE],
        context: &[u8],
        sig: &Ed25519Signature,
    ) -> CryptoResult<()> {
        verify_with_dom2(&self.0, &sig.0, prehashed, Some((1, context)))
    }

    /// Strictly verify an Ed25519ph signature over `prehashed` under `context`
    /// (`dom2(1, context)`), enforcing the same strict rules as
    /// [`Self::verify_strict`]. Returns [`CryptoError::AuthenticationFailed`]
    /// if invalid or if `context.len() > MAX_CONTEXT_SIZE`.
    pub fn verify_ph_strict(
        &self,
        prehashed: &[u8; PREHASH_SIZE],
        context: &[u8],
        sig: &Ed25519Signature,
    ) -> CryptoResult<()> {
        verify_strict_with_dom2(&self.0, &sig.0, prehashed, Some((1, context)))
    }
}

impl core::fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed25519PublicKey(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl From<[u8; PUBLIC_KEY_SIZE]> for Ed25519PublicKey {
    fn from(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl From<Ed25519PublicKey> for [u8; PUBLIC_KEY_SIZE] {
    fn from(pk: Ed25519PublicKey) -> Self {
        pk.0
    }
}

impl AsRef<[u8]> for Ed25519PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; PUBLIC_KEY_SIZE]> for Ed25519PublicKey {
    fn as_ref(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Ed25519PublicKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Ed25519 private (signing) key (32-byte RFC 8032 secret seed).
///
/// Redacted in [`Debug`](core::fmt::Debug) output, compared in constant time,
/// and zeroized automatically on [`Drop`].
#[repr(transparent)]
#[derive(Clone)]
pub struct Ed25519PrivateKey([u8; SECRET_KEY_SIZE]);

impl Ed25519PrivateKey {
    fn zeroize_secrets(&mut self) {
        self.0.zeroize();
    }

    /// Generate a random Ed25519 private key using `rng`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let mut key = Self([0u8; SECRET_KEY_SIZE]);
        rng.try_fill_bytes(&mut key.0)?;
        Ok(key)
    }

    /// Construct a private key from a 32-byte secret seed.
    pub const fn from_bytes(bytes: [u8; SECRET_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a private key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != SECRET_KEY_SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "32",
                actual: bytes.len(),
            });
        }
        let mut key = Self([0u8; SECRET_KEY_SIZE]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// Export the raw 32-byte secret seed inside a [`Zeroizing`] wrapper.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_SIZE]> {
        Zeroizing::new(self.0)
    }

    /// Derive the corresponding Ed25519 public key:
    /// `A = [clamp(SHA512(seed)[0..32])]B`.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        let hash = Zeroizing::new(sha512(&[&self.0]));
        let mut a = Zeroizing::new([0u8; 32]);
        a.copy_from_slice(&hash[..32]);
        clamp_az(&mut a);
        Ed25519PublicKey(ge::to_bytes(&ge::scalarmult_base(&a)))
    }

    /// Sign `msg` with pure Ed25519.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Ed25519Signature {
        sign_with_dom2(&self.0, msg, None)
    }

    /// Sign `msg` with Ed25519ctx under `context` (RFC 8032 §5.1, `dom2(0, context)`).
    ///
    /// Returns [`CryptoError::InvalidParameter`] if `context.len() > MAX_CONTEXT_SIZE`.
    #[must_use = "result must be used"]
    pub fn sign_ctx(&self, msg: &[u8], context: &[u8]) -> CryptoResult<Ed25519Signature> {
        if context.len() > MAX_CONTEXT_SIZE {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidContext,
            ));
        }
        Ok(sign_with_dom2(&self.0, msg, Some((0, context))))
    }

    /// Sign a prehashed message (`SHA-512(msg)` -> 64 bytes) with Ed25519ph
    /// under `context` (RFC 8032 §5.1, `dom2(1, context)`).
    ///
    /// Returns [`CryptoError::InvalidParameter`] if `context.len() > MAX_CONTEXT_SIZE`.
    #[must_use = "result must be used"]
    pub fn sign_ph(
        &self,
        prehashed: &[u8; PREHASH_SIZE],
        context: &[u8],
    ) -> CryptoResult<Ed25519Signature> {
        if context.len() > MAX_CONTEXT_SIZE {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidContext,
            ));
        }
        Ok(sign_with_dom2(&self.0, prehashed, Some((1, context))))
    }
}

impl PartialEq for Ed25519PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for Ed25519PrivateKey {}

impl core::fmt::Debug for Ed25519PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ed25519PrivateKey").finish_non_exhaustive()
    }
}

impl Drop for Ed25519PrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for Ed25519PrivateKey {}

impl From<[u8; SECRET_KEY_SIZE]> for Ed25519PrivateKey {
    fn from(bytes: [u8; SECRET_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for Ed25519PrivateKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Batch-verify a slice of `(public_key, signature, message)` tuples using
/// randomized 128-bit linear combinations and zero heap allocation.
///
/// Every item is checked against the same strict validation rules as
/// [`Ed25519PublicKey::verify_strict`] (canonical `S < L`, canonical encodings
/// of `A` and `R`, and `[8]A != O` / `[8]R != O`). Each item receives an
/// independent non-zero 128-bit random weight `z_i` from `rng` (which must be
/// a cryptographically secure RNG), and the accumulated cofactorless equation
/// is verified:
///
/// `[sum(z_i * S_i mod L)]B == sum([z_i]R_i) + sum([z_i]([k_i]A_i))`.
///
/// Returns `Ok(())` for an empty batch and delegates single-item batches to
/// [`Ed25519PublicKey::verify_strict`].
pub fn verify_batch(
    items: &[(&Ed25519PublicKey, &Ed25519Signature, &[u8])],
    rng: &mut impl CryptoRng,
) -> CryptoResult<()> {
    if items.is_empty() {
        return Ok(());
    }
    if items.len() == 1 {
        let (pk, sig, msg) = items[0];
        return pk.verify_strict(msg, sig);
    }

    let mut s_sum = Zeroizing::new([0u8; 32]);
    let mut r_sum = ge::P3::identity();
    let mut a_sum = ge::P3::identity();
    let mut z_bytes = Zeroizing::new([0u8; 16]);
    let mut z_scalar = Zeroizing::new([0u8; 32]);
    let mut k = Zeroizing::new([0u8; 32]);

    for &(pk, sig, msg) in items {
        let r_enc: &[u8; 32] = sig.0[..32].try_into().unwrap();
        let s: &[u8; 32] = sig.0[32..].try_into().unwrap();
        if !sc::is_canonical(s) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let Some(a_point) = ge::from_bytes_canonical(&pk.0).filter(|a| !a.is_small_order()) else {
            return Err(CryptoError::AuthenticationFailed);
        };
        let Some(r_point) = ge::from_bytes_canonical(r_enc).filter(|r| !r.is_small_order()) else {
            return Err(CryptoError::AuthenticationFailed);
        };

        // Force z_i odd (coprime to cofactor 8) so z_i != 0 and [z_i]T != O
        // for every non-trivial torsion point T, preserving 127 bits of
        // entropy while preventing even weights from masking mixed-order R.
        rng.try_fill_bytes(&mut *z_bytes)?;
        z_bytes[0] |= 1;
        z_scalar[..16].copy_from_slice(&*z_bytes);

        let h = sha512(&[r_enc, &pk.0, msg]);
        *k = sc::reduce_wide(&h);

        // s_sum = (s_sum + z_i * S_i) mod L. B has prime order L, so
        // [z_i * S_i]B = [z_i * S_i mod L]B.
        *s_sum = sc::muladd(&z_scalar, s, &s_sum);
        // r_sum += [z_i]R_i
        r_sum = ge::add(&r_sum, &ge::scalarmult_128(&r_point, &z_bytes));
        // a_sum += [z_i]([k_i]A_i). Reducing z_i*k_i mod L would multiply the
        // torsion component of a mixed-order A_i by (z_i*k_i mod L) instead of
        // z_i*k_i. gcd(L, 8) = 1, so that shift disagrees with verify_strict.
        // z_i is odd, hence invertible mod 8, and the composition preserves
        // torsion exactly: [z_i](R_i + [k_i]A_i - [S_i]B).
        let ka = ge::scalarmult(&a_point, &k);
        a_sum = ge::add(&a_sum, &ge::scalarmult_128(&ka, &z_bytes));
    }

    let lhs = ge::to_bytes(&ge::scalarmult_base(&s_sum));
    let rhs = ge::to_bytes(&ge::add(&r_sum, &a_sum));
    if constant_time_eq(&lhs, &rhs) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}
