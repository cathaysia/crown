#![allow(dead_code)]
//! X25519 Diffie-Hellman (RFC 7748), ported from OpenSSL's
//! `crypto/ec/curve25519.c` (`x25519_scalar_mult` / `X25519_public_from_private`).
//!
//! Montgomery ladder over radix-2^64 field arithmetic (`fe64`). With the
//! `asm` feature the hot operations dispatch to the x25519-x86_64.pl helpers
//! (`x25519_fe64_*`); the ladder itself is the constant-time bit loop from
//! the reference implementation.
//!
//! Keys are represented by [`X25519PrivateKey`] and [`X25519PublicKey`], and
//! key agreement yields a [`SharedSecret`] that is zeroized on drop.

mod fe64;

use crate::error::{CryptoError, CryptoResult};
use crate::rng::CryptoRng;
use crate::utils::subtle::constant_time_eq;
use fe64::{add, cswap, from_bytes, invert, mul, mul121666, sq, sub, to_bytes, Fe64};
use zeroize::{Zeroize, Zeroizing};

pub use crate::core::SharedSecret;

/// X25519 public key size in bytes (32).
pub const PUBLIC_KEY_SIZE: usize = 32;
/// X25519 private scalar size in bytes (32).
pub const PRIVATE_KEY_SIZE: usize = 32;
/// X25519 shared secret size in bytes (32).
pub const SHARED_SECRET_SIZE: usize = 32;

/// Curve25519 base point `u = 9`.
const BASE_POINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// Clamp a private scalar as specified by RFC 7748 / OpenSSL
/// (`e[0] &= 248; e[31] &= 127; e[31] |= 64`).
fn clamp(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

/// Montgomery ladder: `out = scalar * u` on Curve25519.
///
/// This is the Coq-verified ladder from
/// `x25519_scalar_mult_generic_nohw` (AWS-LC / OpenSSL).
fn scalar_mult(out: &mut [u8; 32], scalar: &[u8; 32], u: &[u8; 32]) {
    let mut e = *scalar;
    clamp(&mut e);

    let x1 = from_bytes(u);
    let mut x2: Fe64 = [1, 0, 0, 0];
    let mut z2 = [0u64; 4];
    let mut x3 = x1;
    let mut z3: Fe64 = [1, 0, 0, 0];

    let mut swap = 0u64;
    for pos in (0..=254).rev() {
        let b = ((e[pos / 8] >> (pos & 7)) & 1) as u64;
        swap ^= b;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = b;

        // ladderstep
        let tmp0 = sub(&x3, &z3);
        let tmp1 = sub(&x2, &z2);
        let x2l = add(&x2, &z2);
        let z2l = add(&x3, &z3);
        let mut z3n = mul(&tmp0, &x2l);
        let mut z2n = mul(&z2l, &tmp1);
        let tmp0 = sq(&tmp1);
        let tmp1 = sq(&x2l);
        let x3l = add(&z3n, &z2n);
        z2n = sub(&z3n, &z2n);
        x2 = mul(&tmp1, &tmp0);
        let tmp1l = sub(&tmp1, &tmp0);
        z2 = sq(&z2n);
        z3n = mul121666(&tmp1l);
        x3 = sq(&x3l);
        let tmp0l = add(&tmp0, &z3n);
        z3 = mul(&x1, &z2);
        z2 = mul(&tmp1l, &tmp0l);
    }
    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);

    let mut z2inv = invert(&z2);
    let mut out_fe = mul(&x2, &z2inv);
    *out = to_bytes(&out_fe);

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

/// X25519 public key (32-byte little-endian Montgomery u-coordinate).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct X25519PublicKey([u8; PUBLIC_KEY_SIZE]);

impl X25519PublicKey {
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
}

impl From<[u8; PUBLIC_KEY_SIZE]> for X25519PublicKey {
    fn from(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl From<X25519PublicKey> for [u8; PUBLIC_KEY_SIZE] {
    fn from(pk: X25519PublicKey) -> Self {
        pk.0
    }
}

impl AsRef<[u8]> for X25519PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; PUBLIC_KEY_SIZE]> for X25519PublicKey {
    fn as_ref(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for X25519PublicKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

impl core::fmt::Debug for X25519PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519PublicKey(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// X25519 private key (32-byte scalar, clamped on use per RFC 7748).
///
/// Redacted in [`Debug`](core::fmt::Debug) output, compared in constant time,
/// and zeroized automatically on [`Drop`].
#[repr(transparent)]
#[derive(Clone)]
pub struct X25519PrivateKey([u8; PRIVATE_KEY_SIZE]);

impl X25519PrivateKey {
    fn zeroize_secrets(&mut self) {
        self.0.zeroize();
    }

    /// Generate a random X25519 private key using `rng`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let mut key = Self([0u8; PRIVATE_KEY_SIZE]);
        rng.try_fill_bytes(&mut key.0)?;
        Ok(key)
    }

    /// Construct a private key from a 32-byte array.
    pub const fn from_bytes(bytes: [u8; PRIVATE_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Construct a private key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != PRIVATE_KEY_SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "32",
                actual: bytes.len(),
            });
        }
        let mut key = Self([0u8; PRIVATE_KEY_SIZE]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// Export the raw 32-byte private key inside a [`Zeroizing`] wrapper.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; PRIVATE_KEY_SIZE]> {
        Zeroizing::new(self.0)
    }

    /// Derive the corresponding X25519 public key (`X25519(self, 9)`).
    #[must_use]
    pub fn public_key(&self) -> X25519PublicKey {
        let mut out = [0u8; PUBLIC_KEY_SIZE];
        scalar_mult(&mut out, &self.0, &BASE_POINT);
        X25519PublicKey(out)
    }

    /// Compute the X25519 Diffie-Hellman shared secret with `peer`.
    ///
    /// Returns an error if the shared secret is all zeros (low-order peer
    /// public key), matching OpenSSL's `X25519()`.
    #[must_use = "result must be used"]
    pub fn diffie_hellman(
        &self,
        peer: &X25519PublicKey,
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

impl PartialEq for X25519PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for X25519PrivateKey {}

impl core::fmt::Debug for X25519PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("X25519PrivateKey").finish_non_exhaustive()
    }
}

impl Drop for X25519PrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for X25519PrivateKey {}

impl From<[u8; PRIVATE_KEY_SIZE]> for X25519PrivateKey {
    fn from(bytes: [u8; PRIVATE_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for X25519PrivateKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> CryptoResult<Self> {
        Self::from_slice(bytes)
    }
}

/// Single-use X25519 ephemeral secret.
///
/// [`Self::diffie_hellman`] consumes `self`, so the scalar cannot be reused
/// accidentally. The type is not [`Clone`]. The scalar is zeroized on [`Drop`].
pub struct X25519EphemeralSecret(X25519PrivateKey);

impl X25519EphemeralSecret {
    /// Generate a fresh ephemeral secret from `rng`.
    pub fn generate(rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        Ok(Self(X25519PrivateKey::generate(rng)?))
    }

    /// Derive the corresponding public key without consuming the secret.
    #[must_use]
    pub fn public_key(&self) -> X25519PublicKey {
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
        peer: &X25519PublicKey,
    ) -> CryptoResult<SharedSecret<SHARED_SECRET_SIZE>> {
        self.0.diffie_hellman(peer)
    }
}

impl core::fmt::Debug for X25519EphemeralSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("X25519EphemeralSecret")
            .finish_non_exhaustive()
    }
}

impl Drop for X25519EphemeralSecret {
    fn drop(&mut self) {
        self.0.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for X25519EphemeralSecret {}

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
        let a = X25519EphemeralSecret::generate(&mut rng_a).unwrap();
        let b = X25519PrivateKey::generate(&mut rng_b).unwrap();
        let a_pub = a.public_key();
        let b_pub = b.public_key();
        let ss_a = a.diffie_hellman(&b_pub).unwrap();
        let ss_b = b.diffie_hellman(&a_pub).unwrap();
        assert_eq!(ss_a.as_slice(), ss_b.as_slice());
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests;
