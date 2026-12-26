//! Ed25519 digital signatures (RFC 8032), ported from OpenSSL's
//! ed25519 operations in `crypto/ec/curve25519.c`
//! (`ossl_ed25519_sign`/`ossl_ed25519_verify`).
//!
//! Supports Pure Ed25519 (`sign`/`verify`/`verify_strict`/`verify_batch`),
//! contextualized Ed25519ctx (`sign_ctx`/`verify_ctx`/`verify_ctx_strict`),
//! and prehashed Ed25519ph (`prehash`/`sign_ph`/`verify_ph`/`verify_ph_strict`)
//! using the RFC 8032 §5.1 `dom2(phflag, context)` domain separator.
//!
//! Keys are 32-byte little-endian scalars/encodings and signatures are the
//! concatenated encoding of `R` and `S` (64 bytes).
//!
//! ## Verification Modes
//!
//! - [`verify`], [`verify_ctx`], and [`verify_ph`] match OpenSSL's RFC 8032
//!   verification: they reject non-canonical `S >= L` and undecodable public
//!   keys, and check the cofactorless equation `[S]B - [k]A == R`, while
//!   allowing non-canonical public-key field encodings (`y >= p` or `-0`) and
//!   small-order torsion points.
//! - [`verify_strict`], [`verify_ctx_strict`], and [`verify_ph_strict`]
//!   enforce strict consensus-safe verification matching
//!   `ed25519-dalek::VerifyingKey::verify_strict` and RFC 8032 §8.4: in
//!   addition to rejecting `S >= L`, they reject non-canonical point encodings
//!   (`y >= 2^255 - 19` or `-0` where `x == 0` with sign bit 1) and all 8
//!   small-order torsion points (`[8]P == O`) for **both** the public key `A`
//!   and the signature component `R`, then check the cofactorless equation
//!   `[S]B == R + [k]A`.
//! - [`verify_batch`] performs zero-allocation randomized batch verification
//!   using the same strict per-item rules as [`verify_strict`].

#[cfg(test)]
mod tests;

#[cfg(crown_x86_64_asm)]
pub(crate) mod asm;
mod fe;
mod ge;
mod sc;

use crate::core::CoreWrite;
use crate::hash::sha512::new512;
use crate::hash::Hash;
use crate::rng::Rng;
use crate::utils::subtle::constant_time_eq;
use zeroize::{Zeroize, Zeroizing};

pub const SIGNATURE_SIZE: usize = 64;
pub const PUBLIC_KEY_SIZE: usize = 32;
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
        h.write_all(DOM2_PREFIX).expect("hash write cannot fail");
        h.write_all(&dom_len).expect("hash write cannot fail");
        h.write_all(context).expect("hash write cannot fail");
    }
    for part in parts {
        h.write_all(part).expect("hash write cannot fail");
    }
    h.sum()
}

/// Clamp the first half of the SHA-512 of the secret key into the scalar.
fn clamp_az(az: &mut [u8; 32]) {
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;
}

/// Derive the public key from the 32-byte secret seed:
/// `A = [clamp(SHA512(seed)[0..32])]B`.
pub fn public_from_secret(secret: &[u8; SECRET_KEY_SIZE]) -> [u8; PUBLIC_KEY_SIZE] {
    let mut hash = sha512(&[secret]);
    let mut a = [0u8; 32];
    a.copy_from_slice(&hash[..32]);
    clamp_az(&mut a);
    let public = ge::to_bytes(&ge::scalarmult_base(&a));
    hash.zeroize();
    a.zeroize();
    public
}

/// SHA-512(msg) — the Ed25519ph prehash PH(M) (RFC 8032 §5.1).
pub fn prehash(msg: &[u8]) -> [u8; PREHASH_SIZE] {
    sha512(&[msg])
}

fn sign_with_dom2(
    secret: &[u8; SECRET_KEY_SIZE],
    msg: &[u8],
    dom2: Option<(u8, &[u8])>,
) -> [u8; SIGNATURE_SIZE] {
    if let Some((_, context)) = dom2 {
        assert!(
            context.len() <= MAX_CONTEXT_SIZE,
            "Ed25519 context must be at most 255 octets"
        );
    }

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
    sig
}

fn verify_with_dom2(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    dom2: Option<(u8, &[u8])>,
) -> bool {
    if let Some((_, context)) = dom2 {
        if context.len() > MAX_CONTEXT_SIZE {
            return false;
        }
    }
    if !sc::is_canonical(sig[32..].try_into().unwrap()) {
        return false;
    }
    let a_point = match ge::from_bytes(public) {
        Some(a) => a,
        None => return false,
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

    constant_time_eq(&r_bytes, &sig[..32])
}

fn verify_strict_with_dom2(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    dom2: Option<(u8, &[u8])>,
) -> bool {
    if let Some((_, context)) = dom2 {
        if context.len() > MAX_CONTEXT_SIZE {
            return false;
        }
    }
    let r_enc: &[u8; 32] = sig[..32].try_into().unwrap();
    let s: &[u8; 32] = sig[32..].try_into().unwrap();
    if !sc::is_canonical(s) {
        return false;
    }

    let Some(a_point) = ge::from_bytes_canonical(public).filter(|a| !a.is_small_order()) else {
        return false;
    };
    if !ge::from_bytes_canonical(r_enc).is_some_and(|r| !r.is_small_order()) {
        return false;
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

    constant_time_eq(&r_bytes, r_enc)
}

/// Sign `msg` with the 32-byte secret seed (pure Ed25519). Returns the 64-byte
/// `R || S` signature.
pub fn sign(secret: &[u8; SECRET_KEY_SIZE], msg: &[u8]) -> [u8; SIGNATURE_SIZE] {
    sign_with_dom2(secret, msg, None)
}

/// Verify `sig` over `msg` with the 32-byte compressed public key using
/// OpenSSL-compatible RFC 8032 semantics.
///
/// This rejects `S >= L` and undecodable public keys, then checks
/// `[S]B - [k]A == R`. Unlike [`verify_strict`], it does not reject
/// non-canonical encodings of `public` (`y >= p` or `-0`) or small-order
/// torsion points for `public` or `R`. For consensus-critical or
/// malleability-sensitive protocols, prefer [`verify_strict`] or
/// [`verify_batch`].
pub fn verify(public: &[u8; PUBLIC_KEY_SIZE], sig: &[u8; SIGNATURE_SIZE], msg: &[u8]) -> bool {
    verify_with_dom2(public, sig, msg, None)
}

/// Strictly verify `sig` over `msg` with the 32-byte compressed public key.
///
/// Unlike [`verify`], which mirrors OpenSSL's RFC 8032 verifier,
/// `verify_strict` enforces strict verification rules (matching
/// `ed25519-dalek::VerifyingKey::verify_strict` and RFC 8032 §8.4) to defend
/// against signature malleability and small-order key-substitution attacks:
///
/// 1. Reject non-canonical scalars `S >= L`.
/// 2. Reject non-canonical point encodings for both `public` (`A`) and
///    `sig[..32]` (`R`): `y` must be strictly less than `p = 2^255 - 19`, and
///    `-0` (`x == 0` with sign bit 1) is rejected.
/// 3. Reject all 8 small-order torsion points (orders 1, 2, 4, and 8) for
///    both `A` and `R` by checking `[8]A != O` and `[8]R != O`.
/// 4. Verify the cofactorless equation `[S]B == R + [k]A`.
pub fn verify_strict(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
) -> bool {
    verify_strict_with_dom2(public, sig, msg, None)
}

/// Sign `msg` with Ed25519ctx under `context` (RFC 8032 §5.1, `dom2(0, context)`).
///
/// Panics if `context.len() > MAX_CONTEXT_SIZE` (255 octets).
pub fn sign_ctx(
    secret: &[u8; SECRET_KEY_SIZE],
    msg: &[u8],
    context: &[u8],
) -> [u8; SIGNATURE_SIZE] {
    sign_with_dom2(secret, msg, Some((0, context)))
}

/// Verify an Ed25519ctx signature over `msg` under `context`
/// (`dom2(0, context)`). Returns `false` if `context.len() > MAX_CONTEXT_SIZE`.
pub fn verify_ctx(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    context: &[u8],
) -> bool {
    verify_with_dom2(public, sig, msg, Some((0, context)))
}

/// Strictly verify an Ed25519ctx signature over `msg` under `context`
/// (`dom2(0, context)`), enforcing the same strict rules as [`verify_strict`].
/// Returns `false` if `context.len() > MAX_CONTEXT_SIZE`.
pub fn verify_ctx_strict(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    context: &[u8],
) -> bool {
    verify_strict_with_dom2(public, sig, msg, Some((0, context)))
}

/// Sign a prehashed message (`SHA-512(msg)` -> 64 bytes) with Ed25519ph under
/// `context` (RFC 8032 §5.1, `dom2(1, context)`).
///
/// Panics if `context.len() > MAX_CONTEXT_SIZE` (255 octets).
pub fn sign_ph(
    secret: &[u8; SECRET_KEY_SIZE],
    prehashed_msg: &[u8; PREHASH_SIZE],
    context: &[u8],
) -> [u8; SIGNATURE_SIZE] {
    sign_with_dom2(secret, prehashed_msg, Some((1, context)))
}

/// Verify an Ed25519ph signature over `prehashed_msg` under `context`
/// (`dom2(1, context)`). Returns `false` if `context.len() > MAX_CONTEXT_SIZE`.
pub fn verify_ph(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    prehashed_msg: &[u8; PREHASH_SIZE],
    context: &[u8],
) -> bool {
    verify_with_dom2(public, sig, prehashed_msg, Some((1, context)))
}

/// Strictly verify an Ed25519ph signature over `prehashed_msg` under `context`
/// (`dom2(1, context)`), enforcing the same strict rules as [`verify_strict`].
/// Returns `false` if `context.len() > MAX_CONTEXT_SIZE`.
pub fn verify_ph_strict(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    prehashed_msg: &[u8; PREHASH_SIZE],
    context: &[u8],
) -> bool {
    verify_strict_with_dom2(public, sig, prehashed_msg, Some((1, context)))
}

/// Batch-verify a slice of `(public_key, signature, message)` tuples using
/// randomized 128-bit linear combinations and zero heap allocation.
///
/// Every item is checked against the same strict validation rules as
/// [`verify_strict`] (canonical `S < L`, canonical encodings of `A` and `R`,
/// and `[8]A != O` / `[8]R != O`). Each item receives an independent non-zero
/// 128-bit random weight `z_i` from `rng` (which must be a cryptographically
/// secure RNG), and the accumulated cofactorless equation is verified:
///
/// `[sum(z_i * S_i mod L)]B == sum([z_i]R_i) + sum([(z_i * k_i mod L)]A_i)`.
///
/// Returns `true` for an empty batch and delegates single-item batches to
/// [`verify_strict`].
pub fn verify_batch(
    items: &[(&[u8; PUBLIC_KEY_SIZE], &[u8; SIGNATURE_SIZE], &[u8])],
    rng: &mut impl Rng,
) -> bool {
    if items.is_empty() {
        return true;
    }
    if items.len() == 1 {
        let (pk, sig, msg) = items[0];
        return verify_strict(pk, sig, msg);
    }

    let mut s_sum = Zeroizing::new([0u8; 32]);
    let mut r_sum = ge::P3::identity();
    let mut a_sum = ge::P3::identity();
    let mut z_bytes = Zeroizing::new([0u8; 16]);
    let mut z_scalar = Zeroizing::new([0u8; 32]);
    let mut zk = Zeroizing::new([0u8; 32]);
    let mut k = Zeroizing::new([0u8; 32]);

    for &(pk, sig, msg) in items {
        let r_enc: &[u8; 32] = sig[..32].try_into().unwrap();
        let s: &[u8; 32] = sig[32..].try_into().unwrap();
        if !sc::is_canonical(s) {
            return false;
        }
        let Some(a_point) = ge::from_bytes_canonical(pk).filter(|a| !a.is_small_order()) else {
            return false;
        };
        let Some(r_point) = ge::from_bytes_canonical(r_enc).filter(|r| !r.is_small_order()) else {
            return false;
        };

        // Force z_i odd (coprime to cofactor 8) so z_i != 0 and [z_i]T != O
        // for every non-trivial torsion point T, preserving 127 bits of
        // entropy while preventing even weights from masking mixed-order R.
        rng.fill_bytes(&mut *z_bytes);
        z_bytes[0] |= 1;
        z_scalar[..16].copy_from_slice(&*z_bytes);

        let h = sha512(&[r_enc, pk, msg]);
        *k = sc::reduce_wide(&h);

        // s_sum = (s_sum + z_i * S_i) mod L
        *s_sum = sc::muladd(&z_scalar, s, &s_sum);
        // r_sum += [z_i]R_i
        r_sum = ge::add(&r_sum, &ge::scalarmult_128(&r_point, &z_bytes));
        // a_sum += [(z_i * k_i mod L)]A_i
        *zk = sc::muladd(&z_scalar, &k, &[0u8; 32]);
        a_sum = ge::add(&a_sum, &ge::scalarmult(&a_point, &zk));
    }

    let lhs = ge::to_bytes(&ge::scalarmult_base(&s_sum));
    let rhs = ge::to_bytes(&ge::add(&r_sum, &a_sum));
    constant_time_eq(&lhs, &rhs)
}
