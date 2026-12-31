#![allow(dead_code)]
//! X448 Diffie-Hellman (RFC 7748 §5), software only.
//!
//! Montgomery ladder over the shared radix-2^56 field (`crate::internal::curve448::fe`),
//! shaped after [`crate::x25519`]. Scalars are clamped with
//! `k[0] &= 252; k[55] |= 128` and the ladder runs 448 bit steps.
//!
//! Keys are represented by [`X448PrivateKey`] and [`X448PublicKey`], and
//! key agreement yields a [`SharedSecret`] that is zeroized on drop.

use crate::error::{CryptoError, CryptoResult};
use crate::internal::curve448::fe;
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;
use zeroize::{Zeroize, Zeroizing};

pub use crate::core::SharedSecret;

/// X448 public key size in bytes (56).
pub const PUBLIC_KEY_SIZE: usize = 56;
/// X448 private scalar size in bytes (56).
pub const PRIVATE_KEY_SIZE: usize = 56;
/// X448 shared secret size in bytes (56).
pub const SHARED_SECRET_SIZE: usize = 56;

/// Curve448 base point `u = 5`.
const BASE_POINT: [u8; 56] = {
    let mut b = [0u8; 56];
    b[0] = 5;
    b
};

/// a24 = (A - 2) / 4 = 39081 for the Montgomery curve `y^2 = x^3 + A x^2 + x`
/// with A = 156326 (RFC 7748 §4.2).
const A24: u32 = 39081;

/// Clamp a private scalar as specified by RFC 7748 §5
/// (`e[0] &= 252; e[55] |= 128`).
fn clamp(scalar: &mut [u8; 56]) {
    scalar[0] &= 252;
    scalar[55] |= 128;
}

/// Montgomery ladder: `out = scalar * u` on Curve448.
///
/// Mirrors the RFC 7748 §5 pseudocode: a bit loop over `t = 447..=0`
/// with conditional swaps and the classic differential ladder step.
fn scalar_mult(out: &mut [u8; 56], scalar: &[u8; 56], u: &[u8; 56]) {
    let mut e = *scalar;
    clamp(&mut e);

    let x1 = fe::from_bytes(u);
    let mut x2 = fe::ONE;
    let mut z2 = fe::ZERO;
    let mut x3 = x1;
    let mut z3 = fe::ONE;

    let mut swap = 0u64;
    for pos in (0..=447).rev() {
        let b = ((e[pos / 8] >> (pos & 7)) & 1) as u64;
        swap ^= b;
        fe::cswap(&mut x2, &mut x3, swap);
        fe::cswap(&mut z2, &mut z3, swap);
        swap = b;

        // RFC 7748 §5 ladder step.
        let a = fe::add(&x2, &z2);
        let aa = fe::sq(&a);
        let bv = fe::sub(&x2, &z2);
        let bb = fe::sq(&bv);
        let e_ = fe::sub(&aa, &bb);
        let c = fe::add(&x3, &z3);
        let d = fe::sub(&x3, &z3);
        let da = fe::mul(&d, &a);
        let cb = fe::mul(&c, &bv);
        let x3n = fe::sq(&fe::add(&da, &cb));
        let z3n = fe::mul(&x1, &fe::sq(&fe::sub(&da, &cb)));
        let x2n = fe::mul(&aa, &bb);
        // z2' = E * (AA + a24 * E)
        let z2n = fe::mul(&e_, &fe::add(&aa, &fe::mul_small(&e_, A24)));

        x2 = x2n;
        z2 = z2n;
        x3 = x3n;
        z3 = z3n;
    }
    fe::cswap(&mut x2, &mut x3, swap);
    fe::cswap(&mut z2, &mut z3, swap);

    let mut z2inv = fe::invert(&z2);
    let mut out_fe = fe::mul(&x2, &z2inv);
    *out = fe::to_bytes(&out_fe);

    // Scrub the clamped scalar and ladder coordinates.
    e.zeroize();
    x2.zeroize();
    z2.zeroize();
    x3.zeroize();
    z3.zeroize();
    z2inv.zeroize();
    out_fe.zeroize();
    swap.zeroize();
}

/// X448 public key (56-byte little-endian Montgomery u-coordinate).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct X448PublicKey([u8; PUBLIC_KEY_SIZE]);

impl X448PublicKey {
    /// Construct a public key from a 56-byte array.
    pub const fn from_bytes(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a public key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr: [u8; PUBLIC_KEY_SIZE] =
            bytes.try_into().map_err(|_| CryptoError::InvalidKeySize {
                expected: "56",
                actual: bytes.len(),
            })?;
        Ok(Self(arr))
    }

    /// Borrow the raw 56-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }

    /// Copy the raw 56-byte public key.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0
    }
}

impl From<[u8; PUBLIC_KEY_SIZE]> for X448PublicKey {
    fn from(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl From<X448PublicKey> for [u8; PUBLIC_KEY_SIZE] {
    fn from(pk: X448PublicKey) -> Self {
        pk.0
    }
}

impl AsRef<[u8]> for X448PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; PUBLIC_KEY_SIZE]> for X448PublicKey {
    fn as_ref(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for X448PublicKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

impl core::fmt::Debug for X448PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X448PublicKey(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// X448 private key (56-byte scalar, clamped on use per RFC 7748 §5).
///
/// Redacted in [`Debug`](core::fmt::Debug) output, compared in constant time,
/// and zeroized automatically on [`Drop`].
#[repr(transparent)]
#[derive(Clone)]
pub struct X448PrivateKey([u8; PRIVATE_KEY_SIZE]);

impl X448PrivateKey {
    fn zeroize_secrets(&mut self) {
        self.0.zeroize();
    }

    /// Generate a random X448 private key using `rng`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let mut key = Self([0u8; PRIVATE_KEY_SIZE]);
        rng.try_fill_bytes(&mut key.0)?;
        Ok(key)
    }

    /// Construct a private key from a 56-byte array.
    pub const fn from_bytes(bytes: [u8; PRIVATE_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a private key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != PRIVATE_KEY_SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "56",
                actual: bytes.len(),
            });
        }
        let mut key = Self([0u8; PRIVATE_KEY_SIZE]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// Export the raw 56-byte private key inside a [`Zeroizing`] wrapper.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; PRIVATE_KEY_SIZE]> {
        Zeroizing::new(self.0)
    }

    /// Derive the corresponding X448 public key (`X448(self, 5)`).
    #[must_use]
    pub fn public_key(&self) -> X448PublicKey {
        let mut out = [0u8; PUBLIC_KEY_SIZE];
        scalar_mult(&mut out, &self.0, &BASE_POINT);
        X448PublicKey(out)
    }

    /// Compute the X448 Diffie-Hellman shared secret with `peer`.
    ///
    /// Returns an error if the shared secret is all zeros (low-order peer
    /// public key), matching OpenSSL's `X448()`.
    #[must_use = "result must be used"]
    pub fn diffie_hellman(
        &self,
        peer: &X448PublicKey,
    ) -> CryptoResult<SharedSecret<SHARED_SECRET_SIZE>> {
        let mut out = Zeroizing::new([0u8; SHARED_SECRET_SIZE]);
        scalar_mult(&mut out, &self.0, &peer.0);
        if constant_time_eq(out.as_slice(), &[0u8; SHARED_SECRET_SIZE]) {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::SmallOrderPoint,
            ));
        }
        Ok(SharedSecret::new(*out))
    }
}

impl PartialEq for X448PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for X448PrivateKey {}

impl core::fmt::Debug for X448PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("X448PrivateKey").finish_non_exhaustive()
    }
}

impl Drop for X448PrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for X448PrivateKey {}

impl From<[u8; PRIVATE_KEY_SIZE]> for X448PrivateKey {
    fn from(bytes: [u8; PRIVATE_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for X448PrivateKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Single-use X448 ephemeral secret.
///
/// [`Self::diffie_hellman`] consumes `self`, so the scalar cannot be reused
/// accidentally. The type is not [`Clone`]. The scalar is zeroized on [`Drop`].
pub struct X448EphemeralSecret(X448PrivateKey);

impl X448EphemeralSecret {
    /// Generate a fresh ephemeral secret from `rng`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        Ok(Self(X448PrivateKey::generate(rng)?))
    }

    /// Derive the corresponding public key without consuming the secret.
    #[must_use]
    pub fn public_key(&self) -> X448PublicKey {
        self.0.public_key()
    }

    /// Compute the shared secret with `peer`, consuming this ephemeral secret.
    ///
    /// # Errors
    ///
    /// Returns an error if `peer` is a low-order public key.
    #[must_use = "result must be used"]
    pub fn diffie_hellman(
        self,
        peer: &X448PublicKey,
    ) -> CryptoResult<SharedSecret<SHARED_SECRET_SIZE>> {
        self.0.diffie_hellman(peer)
    }
}

impl core::fmt::Debug for X448EphemeralSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("X448EphemeralSecret")
            .finish_non_exhaustive()
    }
}

impl Drop for X448EphemeralSecret {
    fn drop(&mut self) {
        self.0.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for X448EphemeralSecret {}

#[cfg(test)]
mod ephemeral_tests {
    use super::*;

    struct IncRng(u8);

    impl CryptoRng for IncRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            for b in out.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(17);
            }
            Ok(())
        }
    }

    #[test]
    fn ephemeral_agrees_with_static_key() {
        let mut rng_a = IncRng(3);
        let mut rng_b = IncRng(9);
        let a = X448EphemeralSecret::generate(&mut rng_a).unwrap();
        let b = X448PrivateKey::generate(&mut rng_b).unwrap();
        let a_pub = a.public_key();
        let b_pub = b.public_key();
        let ss_a = a.diffie_hellman(&b_pub).unwrap();
        let ss_b = b.diffie_hellman(&a_pub).unwrap();
        assert_eq!(ss_a.as_slice(), ss_b.as_slice());
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests;
