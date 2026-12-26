#![forbid(unsafe_code)]
//! Ed448 digital signatures (RFC 8032 §5.2), software only.
//!
//! Pure Ed448 (phflag = 0) and Ed448ph (phflag = 1) with a required
//! context string (possibly empty), the `dom4` domain prefix,
//! SHAKE256 hashing, and the edwards448 group from [`ge`]. Signatures
//! are 114 bytes (`R || S` with 57 bytes each); public keys and secret
//! seeds are 57 bytes.
//!
//! ## Verification Modes
//!
//! - [`verify`] and [`verify_ph`] implement standard RFC 8032 §5.2.7
//!   cofactorless verification: they reject oversized contexts, non-canonical
//!   `S >= L`, and non-canonical or undecodable points, while allowing
//!   canonical small-order torsion points.
//! - [`verify_strict`] and [`verify_ph_strict`] additionally reject all 4
//!   small-order torsion points (`[4]P == O`) for **both** the public key `A`
//!   and the signature component `R` before checking `[S]B == R + [k]A`.
//! - [`verify_batch`] performs randomized 128-bit batch verification over pure
//!   Ed448 `(public, sig, msg, context)` items using the same strict per-item
//!   rules as [`verify_strict`].

#[cfg(test)]
mod tests;

mod ge;
mod sc;

use crate::core::{CoreRead, CoreWrite};
use crate::hash::sha3::new_shake256;
use crate::rng::Rng;
use crate::utils::subtle::constant_time_eq;
use zeroize::{Zeroize, Zeroizing};

pub const SIGNATURE_SIZE: usize = 114;
pub const PUBLIC_KEY_SIZE: usize = 57;
pub const SECRET_KEY_SIZE: usize = 57;

/// SHAKE256 prehash size used by Ed448ph (RFC 8032 §5.2, PH(x) = SHAKE256(x, 64)).
pub const PREHASH_SIZE: usize = 64;

/// Maximum context length accepted by RFC 8032 §5.2.
pub const MAX_CONTEXT_SIZE: usize = 255;

/// SHAKE256 over the concatenation of `parts`, squeezed to 114 bytes.
fn shake256(parts: &[&[u8]]) -> [u8; 114] {
    let mut h = new_shake256();
    for part in parts {
        h.write_all(part).expect("hash write cannot fail");
    }
    let mut out = [0u8; 114];
    h.read_exact(&mut out).expect("shake read cannot fail");
    out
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
fn expand_seed(secret: &[u8; SECRET_KEY_SIZE]) -> ([u8; 57], [u8; 57]) {
    let mut hash = shake256(&[secret]);
    let mut s = [0u8; 57];
    s.copy_from_slice(&hash[..57]);
    clamp_s(&mut s);
    let mut prefix = [0u8; 57];
    prefix.copy_from_slice(&hash[57..114]);
    hash.zeroize();
    (s, prefix)
}

/// Derive the public key from the 57-byte secret seed:
/// `A = [clamp(SHAKE256(seed, 114)[0..57])]B`.
pub fn public_from_secret(secret: &[u8; SECRET_KEY_SIZE]) -> [u8; PUBLIC_KEY_SIZE] {
    let (s, _prefix) = expand_seed(secret);
    let s = Zeroizing::new(s);
    let _prefix = Zeroizing::new(_prefix);
    ge::to_bytes(&ge::scalarmult_base(&s))
}

/// SHAKE256(msg) squeezed to 64 bytes — the Ed448ph prehash PH(M).
pub fn prehash(msg: &[u8]) -> [u8; PREHASH_SIZE] {
    let mut h = new_shake256();
    h.write_all(msg).expect("hash write cannot fail");
    let mut out = [0u8; PREHASH_SIZE];
    h.read_exact(&mut out).expect("shake read cannot fail");
    out
}

fn sign_inner(
    secret: &[u8; SECRET_KEY_SIZE],
    msg: &[u8],
    context: &[u8],
    phflag: u8,
) -> [u8; SIGNATURE_SIZE] {
    assert!(
        context.len() <= MAX_CONTEXT_SIZE,
        "Ed448 context must be at most 255 octets"
    );

    let (s, prefix) = expand_seed(secret);
    let s = Zeroizing::new(s);
    let prefix = Zeroizing::new(prefix);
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
    sig
}

fn verify_inner(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    context: &[u8],
    phflag: u8,
    strict: bool,
) -> bool {
    if context.len() > MAX_CONTEXT_SIZE {
        return false;
    }
    let r_enc: &[u8; 57] = sig[..57].try_into().unwrap();
    let s: &[u8; 57] = sig[57..].try_into().unwrap();
    if !sc::is_canonical(s) {
        return false;
    }
    let Some(a_point) = ge::from_bytes_canonical(public) else {
        return false;
    };
    let Some(r_point) = ge::from_bytes_canonical(r_enc) else {
        return false;
    };
    if strict && (a_point.is_small_order() || r_point.is_small_order()) {
        return false;
    }

    // k = SHAKE256(dom4 || R || A || M)
    let dom_len = dom4_len_byte(phflag, context);
    let hash = shake256(&[b"SigEd448", &dom_len, context, r_enc, public, msg]);
    let k = sc::reduce_wide(&hash);

    // Check [S]B = R + [k]A (cofactorless, sufficient per RFC 8032 §5.2.7).
    let lhs = ge::to_bytes(&ge::scalarmult_base(s));
    let rhs = ge::to_bytes(&ge::add(&r_point, &ge::scalarmult(&a_point, &k)));

    constant_time_eq(&lhs, &rhs)
}

/// Sign `msg` with the 57-byte secret seed under `context` (at most
/// 255 octets, may be empty). Returns the 114-byte `R || S` signature.
pub fn sign(secret: &[u8; SECRET_KEY_SIZE], msg: &[u8], context: &[u8]) -> [u8; SIGNATURE_SIZE] {
    sign_inner(secret, msg, context, 0)
}

/// Verify `sig` over `msg` under `context` with the 57-byte compressed
/// public key.
pub fn verify(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    context: &[u8],
) -> bool {
    verify_inner(public, sig, msg, context, 0, false)
}

/// Strictly verify `sig` over `msg` under `context` with the 57-byte
/// compressed public key.
///
/// In addition to standard RFC 8032 checks (`context.len() <= 255`,
/// canonical `S < L`, canonical encodings of `public` and `R` with zero
/// unused bits, `y < p`, and no `-0`), this rejects all 4 edwards448
/// small-order torsion points (`[4]A == O` or `[4]R == O`) before verifying
/// the cofactorless equation `[S]B == R + [k]A`.
pub fn verify_strict(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    msg: &[u8],
    context: &[u8],
) -> bool {
    verify_inner(public, sig, msg, context, 0, true)
}

/// Sign a prehashed message (SHAKE256(msg) → 64 bytes) with Ed448ph
/// (RFC 8032 §5.2, phflag = 1).
pub fn sign_ph(
    secret: &[u8; SECRET_KEY_SIZE],
    prehashed_msg: &[u8; PREHASH_SIZE],
    context: &[u8],
) -> [u8; SIGNATURE_SIZE] {
    sign_inner(secret, prehashed_msg, context, 1)
}

/// Verify an Ed448ph signature over a prehashed message (phflag = 1).
pub fn verify_ph(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    prehashed_msg: &[u8; PREHASH_SIZE],
    context: &[u8],
) -> bool {
    verify_inner(public, sig, prehashed_msg, context, 1, false)
}

/// Strictly verify an Ed448ph signature over a prehashed message (phflag = 1),
/// enforcing the same strict rules as [`verify_strict`].
pub fn verify_ph_strict(
    public: &[u8; PUBLIC_KEY_SIZE],
    sig: &[u8; SIGNATURE_SIZE],
    prehashed_msg: &[u8; PREHASH_SIZE],
    context: &[u8],
) -> bool {
    verify_inner(public, sig, prehashed_msg, context, 1, true)
}

/// Batch-verify a slice of `(public_key, signature, message, context)` tuples
/// using randomized 128-bit linear combinations and zero heap allocation.
///
/// Every item is checked against the same strict validation rules as
/// [`verify_strict`] (`context.len() <= 255`, canonical `S < L`, canonical
/// encodings of `A` and `R`, and `[4]A != O` / `[4]R != O`). Each item
/// receives an independent non-zero 128-bit random weight `z_i` from `rng`
/// (which must be a cryptographically secure RNG), and the accumulated
/// cofactorless equation is verified:
///
/// `[sum(z_i * S_i mod L)]B == sum([z_i]R_i) + sum([(z_i * k_i mod L)]A_i)`.
///
/// Returns `true` for an empty batch and delegates single-item batches to
/// [`verify_strict`].
#[allow(clippy::type_complexity)]
pub fn verify_batch(
    items: &[(&[u8; PUBLIC_KEY_SIZE], &[u8; SIGNATURE_SIZE], &[u8], &[u8])],
    rng: &mut impl Rng,
) -> bool {
    if items.is_empty() {
        return true;
    }
    if items.len() == 1 {
        let (pk, sig, msg, context) = items[0];
        return verify_strict(pk, sig, msg, context);
    }

    let mut s_sum = Zeroizing::new([0u8; 57]);
    let mut r_sum = ge::P3::identity();
    let mut a_sum = ge::P3::identity();
    let mut z_bytes = Zeroizing::new([0u8; 16]);
    let mut z_scalar = Zeroizing::new([0u8; 57]);
    let mut zk = Zeroizing::new([0u8; 57]);
    let mut k = Zeroizing::new([0u8; 57]);

    for &(pk, sig, msg, context) in items {
        if context.len() > MAX_CONTEXT_SIZE {
            return false;
        }
        let r_enc: &[u8; 57] = sig[..57].try_into().unwrap();
        let s: &[u8; 57] = sig[57..].try_into().unwrap();
        if !sc::is_canonical(s) {
            return false;
        }
        let Some(a_point) = ge::from_bytes_canonical(pk).filter(|a| !a.is_small_order()) else {
            return false;
        };
        let Some(r_point) = ge::from_bytes_canonical(r_enc).filter(|r| !r.is_small_order()) else {
            return false;
        };

        // Force z_i odd (coprime to cofactor 4) so z_i != 0 and [z_i]T != O
        // for every non-trivial torsion point T, preserving 127 bits of
        // entropy while preventing even weights from masking mixed-order R.
        rng.fill_bytes(&mut *z_bytes);
        z_bytes[0] |= 1;
        z_scalar[..16].copy_from_slice(&*z_bytes);

        let dom_len = dom4_len_byte(0, context);
        let hash = shake256(&[b"SigEd448", &dom_len, context, r_enc, pk, msg]);
        *k = sc::reduce_wide(&hash);

        // s_sum = (s_sum + z_i * S_i) mod L
        *s_sum = sc::muladd(&z_scalar, s, &s_sum);
        // r_sum += [z_i]R_i
        r_sum = ge::add(&r_sum, &ge::scalarmult_128(&r_point, &z_bytes));
        // a_sum += [(z_i * k_i mod L)]A_i
        *zk = sc::muladd(&z_scalar, &k, &[0u8; 57]);
        a_sum = ge::add(&a_sum, &ge::scalarmult(&a_point, &zk));
    }

    let lhs = ge::to_bytes(&ge::scalarmult_base(&s_sum));
    let rhs = ge::to_bytes(&ge::add(&r_sum, &a_sum));
    constant_time_eq(&lhs, &rhs)
}
