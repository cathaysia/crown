//! Ed448 digital signatures (RFC 8032 §5.2), software only.
//!
//! Pure Ed448 (phflag = 0) and Ed448ph (phflag = 1) with a required
//! context string (possibly empty), the `dom4` domain prefix,
//! SHAKE256 hashing, and the edwards448 group from `ge`. Signatures
//! are represented by [`Ed448Signature`] (114 bytes, `R || S` with 57 bytes
//! each); public keys and secret seeds are represented by [`Ed448PublicKey`]
//! and [`Ed448PrivateKey`] (57 bytes each).
//!
//! ## Verification Modes
//!
//! - [`Ed448PublicKey::verify`] and [`Ed448PublicKey::verify_ph`] implement
//!   standard RFC 8032 §5.2.7 cofactorless verification: they reject oversized
//!   contexts, non-canonical `S >= L`, and non-canonical or undecodable points,
//!   while allowing canonical small-order torsion points.
//! - [`Ed448PublicKey::verify_strict`] and [`Ed448PublicKey::verify_ph_strict`]
//!   additionally reject all 4 small-order torsion points (`[4]P == O`) for
//!   **both** the public key `A` and the signature component `R` before
//!   checking `[S]B == R + [k]A`.
//! - [`verify_batch`] performs randomized 128-bit batch verification over pure
//!   Ed448 `(public, sig, msg, context)` items using the same strict per-item
//!   rules as [`Ed448PublicKey::verify_strict`].

#[cfg(test)]
mod tests;

mod ge;
mod sc;

use crate::core::{ExtendableOutput, Update, XofReader};
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha3::new_shake256;
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;
use zeroize::{Zeroize, Zeroizing};

/// Ed448 signature size in bytes (114).
pub const SIGNATURE_SIZE: usize = 114;
/// Ed448 compressed public key size in bytes (57).
pub const PUBLIC_KEY_SIZE: usize = 57;
/// Ed448 secret key seed size in bytes (57).
pub const SECRET_KEY_SIZE: usize = 57;

/// SHAKE256 prehash size used by Ed448ph (RFC 8032 §5.2, PH(x) = SHAKE256(x, 64)).
pub const PREHASH_SIZE: usize = 64;

/// Maximum context length accepted by RFC 8032 §5.2.
pub const MAX_CONTEXT_SIZE: usize = 255;

/// SHAKE256 over the concatenation of `parts`, squeezed to 114 bytes.
fn shake256(parts: &[&[u8]]) -> [u8; 114] {
    let mut h = new_shake256();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof().squeeze_array()
}

/// `dom4(phflag, context) = "SigEd448" || phflag || context_len || context`.
/// Returns the two middle octets so callers can splice in `context`.
fn dom4_len_byte(phflag: u8, context: &[u8]) -> [u8; 2] {
    [phflag, context.len() as u8]
}

/// Clamp the first 57 bytes of the SHAKE256 of the secret seed into the
/// scalar (RFC 8032 §5.2.5 step 2): clear the two least significant
/// bits of the first octet, clear all eight bits of the last octet, set
/// the highest bit of the second-to-last octet.
fn clamp_s(s: &mut [u8; 57]) {
    s[0] &= 0xfc;
    s[55] |= 0x80;
    s[56] = 0;
}

/// Expand the 57-byte secret seed into the clamped scalar `s` and the
/// 57-byte `prefix` (the second half of SHAKE256(seed, 114)).
fn expand_seed(secret: &[u8; SECRET_KEY_SIZE]) -> (Zeroizing<[u8; 57]>, Zeroizing<[u8; 57]>) {
    let hash = Zeroizing::new(shake256(&[secret]));
    let mut s = Zeroizing::new([0u8; 57]);
    s.copy_from_slice(&hash[..57]);
    clamp_s(&mut s);
    let mut prefix = Zeroizing::new([0u8; 57]);
    prefix.copy_from_slice(&hash[57..114]);
    (s, prefix)
}

/// SHAKE256(msg) squeezed to 64 bytes — the Ed448ph prehash PH(M).
pub fn prehash(msg: &[u8]) -> [u8; PREHASH_SIZE] {
    let mut h = new_shake256();
    h.update(msg);
    h.finalize_xof().squeeze_array()
}

fn sign_inner(
    secret: &[u8; SECRET_KEY_SIZE],
    msg: &[u8],
    context: &[u8],
    phflag: u8,
) -> CryptoResult<Ed448Signature> {
    if context.len() > MAX_CONTEXT_SIZE {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidContext,
        ));
    }

    let (s, prefix) = expand_seed(secret);
    let public = ge::to_bytes(&ge::scalarmult_base(&s));
    let dom_len = dom4_len_byte(phflag, context);

    // r = SHAKE256(dom4 || prefix || M) as a little-endian integer.
    let nonce_hash = Zeroizing::new(shake256(&[b"SigEd448", &dom_len, context, &*prefix, msg]));
    let r = Zeroizing::new(sc::reduce_wide(&nonce_hash));
    let r_bytes = ge::to_bytes(&ge::scalarmult_base(&r));

    // k = SHAKE256(dom4 || R || A || M)
    let hash = shake256(&[b"SigEd448", &dom_len, context, &r_bytes, &public, msg]);
    let k = sc::reduce_wide(&hash);

    // S = (r + k * s) mod L
    let s_val = sc::muladd(&k, &s, &r);

    let mut sig = [0u8; SIGNATURE_SIZE];
    sig[..57].copy_from_slice(&r_bytes);
    sig[57..].copy_from_slice(&s_val);
    Ok(Ed448Signature(sig))
}

fn verify_inner(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    context: &[u8],
    phflag: u8,
    strict: bool,
) -> CryptoResult<()> {
    if context.len() > MAX_CONTEXT_SIZE {
        return Err(CryptoError::AuthenticationFailed);
    }
    let r_enc: &[u8; 57] = sig[..57].try_into().unwrap();
    let s: &[u8; 57] = sig[57..].try_into().unwrap();
    if !sc::is_canonical(s) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let Some(a_point) = ge::from_bytes_canonical(public) else {
        return Err(CryptoError::AuthenticationFailed);
    };
    let Some(r_point) = ge::from_bytes_canonical(r_enc) else {
        return Err(CryptoError::AuthenticationFailed);
    };
    if strict && (a_point.is_small_order() || r_point.is_small_order()) {
        return Err(CryptoError::AuthenticationFailed);
    }

    // k = SHAKE256(dom4 || R || A || M)
    let dom_len = dom4_len_byte(phflag, context);
    let hash = shake256(&[b"SigEd448", &dom_len, context, r_enc, public, msg]);
    let k = sc::reduce_wide(&hash);

    // Check [S]B = R + [k]A (cofactorless, sufficient per RFC 8032 §5.2.7).
    let lhs = ge::to_bytes(&ge::scalarmult_base(s));
    let rhs = ge::to_bytes(&ge::add(&r_point, &ge::scalarmult(&a_point, &k)));

    if constant_time_eq(&lhs, &rhs) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// Ed448 signature (114-byte `R || S` encoding).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ed448Signature([u8; SIGNATURE_SIZE]);

impl Ed448Signature {
    /// Construct a signature from a 114-byte array.
    pub const fn from_bytes(bytes: [u8; SIGNATURE_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a signature from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr: [u8; SIGNATURE_SIZE] = bytes.try_into().map_err(|_| CryptoError::InvalidLength)?;
        Ok(Self(arr))
    }

    /// Borrow the raw 114-byte signature.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_SIZE] {
        &self.0
    }

    /// Copy the raw 114-byte signature.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_SIZE] {
        self.0
    }
}

impl From<[u8; SIGNATURE_SIZE]> for Ed448Signature {
    fn from(bytes: [u8; SIGNATURE_SIZE]) -> Self {
        Self(bytes)
    }
}

impl From<Ed448Signature> for [u8; SIGNATURE_SIZE] {
    fn from(sig: Ed448Signature) -> Self {
        sig.0
    }
}

impl AsRef<[u8]> for Ed448Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; SIGNATURE_SIZE]> for Ed448Signature {
    fn as_ref(&self) -> &[u8; SIGNATURE_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Ed448Signature {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Ed448 public (verifying) key (57-byte compressed Edwards point).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ed448PublicKey([u8; PUBLIC_KEY_SIZE]);

impl Ed448PublicKey {
    /// Construct a public key from a 57-byte array.
    pub const fn from_bytes(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a public key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr: [u8; PUBLIC_KEY_SIZE] =
            bytes.try_into().map_err(|_| CryptoError::InvalidKeySize {
                expected: "57",
                actual: bytes.len(),
            })?;
        Ok(Self(arr))
    }

    /// Borrow the raw 57-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }

    /// Copy the raw 57-byte public key.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0
    }

    /// Verify `sig` over `msg` under `context`.
    pub fn verify(&self, msg: &[u8], context: &[u8], sig: &Ed448Signature) -> CryptoResult<()> {
        verify_inner(&self.0, &sig.0, msg, context, 0, false)
    }

    /// Strictly verify `sig` over `msg` under `context`.
    ///
    /// In addition to standard RFC 8032 checks (`context.len() <= 255`,
    /// canonical `S < L`, canonical encodings of `self` and `R` with zero
    /// unused bits, `y < p`, and no `-0`), this rejects all 4 edwards448
    /// small-order torsion points (`[4]A == O` or `[4]R == O`) before verifying
    /// the cofactorless equation `[S]B == R + [k]A`.
    pub fn verify_strict(
        &self,
        msg: &[u8],
        context: &[u8],
        sig: &Ed448Signature,
    ) -> CryptoResult<()> {
        verify_inner(&self.0, &sig.0, msg, context, 0, true)
    }

    /// Verify an Ed448ph signature over a prehashed message (phflag = 1).
    pub fn verify_ph(
        &self,
        prehashed: &[u8; PREHASH_SIZE],
        context: &[u8],
        sig: &Ed448Signature,
    ) -> CryptoResult<()> {
        verify_inner(&self.0, &sig.0, prehashed, context, 1, false)
    }

    /// Strictly verify an Ed448ph signature over a prehashed message (phflag = 1),
    /// enforcing the same strict rules as [`Self::verify_strict`].
    pub fn verify_ph_strict(
        &self,
        prehashed: &[u8; PREHASH_SIZE],
        context: &[u8],
        sig: &Ed448Signature,
    ) -> CryptoResult<()> {
        verify_inner(&self.0, &sig.0, prehashed, context, 1, true)
    }
}

impl core::fmt::Debug for Ed448PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed448PublicKey(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl From<[u8; PUBLIC_KEY_SIZE]> for Ed448PublicKey {
    fn from(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl From<Ed448PublicKey> for [u8; PUBLIC_KEY_SIZE] {
    fn from(pk: Ed448PublicKey) -> Self {
        pk.0
    }
}

impl AsRef<[u8]> for Ed448PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; PUBLIC_KEY_SIZE]> for Ed448PublicKey {
    fn as_ref(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Ed448PublicKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Ed448 private (signing) key (57-byte RFC 8032 secret seed).
///
/// Redacted in [`Debug`](core::fmt::Debug) output, compared in constant time,
/// and zeroized automatically on [`Drop`].
#[repr(transparent)]
#[derive(Clone)]
pub struct Ed448PrivateKey([u8; SECRET_KEY_SIZE]);

impl Ed448PrivateKey {
    fn zeroize_secrets(&mut self) {
        self.0.zeroize();
    }

    /// Generate a random Ed448 private key using `rng`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let mut key = Self([0u8; SECRET_KEY_SIZE]);
        rng.try_fill_bytes(&mut key.0)?;
        Ok(key)
    }

    /// Construct a private key from a 57-byte secret seed.
    pub const fn from_bytes(bytes: [u8; SECRET_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a private key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != SECRET_KEY_SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "57",
                actual: bytes.len(),
            });
        }
        let mut key = Self([0u8; SECRET_KEY_SIZE]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// Export the raw 57-byte secret seed inside a [`Zeroizing`] wrapper.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_SIZE]> {
        Zeroizing::new(self.0)
    }

    /// Derive the corresponding Ed448 public key:
    /// `A = [clamp(SHAKE256(seed, 114)[0..57])]B`.
    #[must_use]
    pub fn public_key(&self) -> Ed448PublicKey {
        let (s, _prefix) = expand_seed(&self.0);
        Ed448PublicKey(ge::to_bytes(&ge::scalarmult_base(&s)))
    }

    /// Sign `msg` under `context` (at most 255 octets, may be empty).
    ///
    /// Returns [`CryptoError::InvalidParameter`] if `context.len() > MAX_CONTEXT_SIZE`.
    #[must_use = "result must be used"]
    pub fn sign(&self, msg: &[u8], context: &[u8]) -> CryptoResult<Ed448Signature> {
        sign_inner(&self.0, msg, context, 0)
    }

    /// Sign a prehashed message (`SHAKE256(msg, 64)`) with Ed448ph
    /// (RFC 8032 §5.2, phflag = 1).
    ///
    /// Returns [`CryptoError::InvalidParameter`] if `context.len() > MAX_CONTEXT_SIZE`.
    #[must_use = "result must be used"]
    pub fn sign_ph(
        &self,
        prehashed: &[u8; PREHASH_SIZE],
        context: &[u8],
    ) -> CryptoResult<Ed448Signature> {
        sign_inner(&self.0, prehashed, context, 1)
    }
}

impl PartialEq for Ed448PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for Ed448PrivateKey {}

impl core::fmt::Debug for Ed448PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ed448PrivateKey").finish_non_exhaustive()
    }
}

impl Drop for Ed448PrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for Ed448PrivateKey {}

impl From<[u8; SECRET_KEY_SIZE]> for Ed448PrivateKey {
    fn from(bytes: [u8; SECRET_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for Ed448PrivateKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Batch-verify a slice of `(public_key, signature, message, context)` tuples
/// using randomized 128-bit linear combinations and zero heap allocation.
///
/// Every item is checked against the same strict validation rules as
/// [`Ed448PublicKey::verify_strict`] (`context.len() <= 255`, canonical
/// `S < L`, canonical encodings of `A` and `R`, and `[4]A != O` / `[4]R != O`).
/// Each item receives an independent non-zero 128-bit random weight `z_i` from
/// `rng` (which must be a cryptographically secure RNG), and the accumulated
/// cofactorless equation is verified:
///
/// `[sum(z_i * S_i mod L)]B == sum([z_i]R_i) + sum([z_i]([k_i]A_i))`.
///
/// Returns `Ok(())` for an empty batch and delegates single-item batches to
/// [`Ed448PublicKey::verify_strict`].
#[allow(clippy::type_complexity)]
pub fn verify_batch(
    items: &[(&Ed448PublicKey, &Ed448Signature, &[u8], &[u8])],
    rng: &mut impl CryptoRng,
) -> CryptoResult<()> {
    if items.is_empty() {
        return Ok(());
    }
    if items.len() == 1 {
        let (pk, sig, msg, context) = items[0];
        return pk.verify_strict(msg, context, sig);
    }

    let mut s_sum = Zeroizing::new([0u8; 57]);
    let mut r_sum = ge::P3::identity();
    let mut a_sum = ge::P3::identity();
    let mut z_bytes = Zeroizing::new([0u8; 16]);
    let mut z_scalar = Zeroizing::new([0u8; 57]);
    let mut k = Zeroizing::new([0u8; 57]);

    for &(pk, sig, msg, context) in items {
        if context.len() > MAX_CONTEXT_SIZE {
            return Err(CryptoError::AuthenticationFailed);
        }
        let r_enc: &[u8; 57] = sig.0[..57].try_into().unwrap();
        let s: &[u8; 57] = sig.0[57..].try_into().unwrap();
        if !sc::is_canonical(s) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let Some(a_point) = ge::from_bytes_canonical(&pk.0).filter(|a| !a.is_small_order()) else {
            return Err(CryptoError::AuthenticationFailed);
        };
        let Some(r_point) = ge::from_bytes_canonical(r_enc).filter(|r| !r.is_small_order()) else {
            return Err(CryptoError::AuthenticationFailed);
        };

        // Force z_i odd (coprime to cofactor 4) so z_i != 0 and [z_i]T != O
        // for every non-trivial torsion point T, preserving 127 bits of
        // entropy while preventing even weights from masking mixed-order R.
        rng.try_fill_bytes(&mut *z_bytes)?;
        z_bytes[0] |= 1;
        z_scalar[..16].copy_from_slice(&*z_bytes);

        let dom_len = dom4_len_byte(0, context);
        let hash = shake256(&[b"SigEd448", &dom_len, context, r_enc, &pk.0, msg]);
        *k = sc::reduce_wide(&hash);

        // s_sum = (s_sum + z_i * S_i) mod L. B has prime order L, so
        // [z_i * S_i]B = [z_i * S_i mod L]B.
        *s_sum = sc::muladd(&z_scalar, s, &s_sum);
        // r_sum += [z_i]R_i
        r_sum = ge::add(&r_sum, &ge::scalarmult_128(&r_point, &z_bytes));
        // a_sum += [z_i]([k_i]A_i). Reducing z_i*k_i mod L corrupts the torsion
        // component of a mixed-order A_i because gcd(L, 4) = 1. z_i is odd, so
        // [z_i] is invertible on the torsion subgroup and the composition
        // matches verify_strict: [z_i](R_i + [k_i]A_i - [S_i]B).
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
