//! RSA prime generation, following OpenSSL `crypto/bn/bn_prime.c`
//! (`BN_generate_prime_ex2`) and the RSA key generator's checks:
//!
//! * candidates have their top two bits set and are odd,
//! * `gcd(candidate - 1, e) == 1`,
//! * trial division by all small primes below ~17864,
//! * Miller-Rabin with 64 rounds (128 above 2048 bits) — the modern
//!   `bn_mr_min_checks` default.

use crate::error::{CryptoError, CryptoResult};
use crate::internal::bn::Bn;
use crate::rng::CryptoRng;
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Miller-Rabin rounds per `bn_mr_min_checks`.
fn mr_rounds(bits: usize) -> usize {
    if bits > 2048 {
        128
    } else {
        64
    }
}

/// All primes below 17864 (OpenSSL's trial-division table size), computed
/// with a simple sieve.
#[cfg(feature = "legacy")]
pub(crate) fn small_primes_for_testing() -> Vec<u64> {
    small_primes()
}

fn small_primes() -> Vec<u64> {
    const LIMIT: usize = 17864;
    let mut sieve = alloc::vec![true; LIMIT];
    // π(20000) = 2262 bounds the prime count below LIMIT.
    let mut out = Vec::with_capacity(2262);
    for i in 2..LIMIT {
        if sieve[i] {
            out.push(i as u64);
            let mut j = i * i;
            while j < LIMIT {
                sieve[j] = false;
                j += i;
            }
        }
    }
    out
}

/// Generate a `bits`-bit probable prime coprime to `e` (i.e. with
/// `gcd(p - 1, e) == 1`).
pub fn generate_prime(bits: usize, e: u64, rng: &mut impl CryptoRng) -> CryptoResult<Bn> {
    if bits < 128 {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::OutOfRange,
        ));
    }
    if e < 3 || e.is_multiple_of(2) {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::OutOfRange,
        ));
    }
    let e_bn = Bn::from_u64(e);
    let primes = small_primes();

    loop {
        // Random candidate: top two bits set, bottom bit odd
        // (BN_RAND_TOP_TWO | BN_RAND_BOTTOM_ODD).
        let mut bytes = Zeroizing::new(alloc::vec![0u8; bits.div_ceil(8)]);
        rng.try_fill_bytes(&mut bytes)?;
        let extra = bytes.len() * 8 - bits;
        if extra > 0 {
            bytes[0] &= 0xff >> extra;
        }
        bytes[0] |= 0xc0 >> extra;
        *bytes.last_mut().unwrap() |= 1;
        let mut cand = Zeroizing::new(Bn::from_be_bytes(&bytes));

        // The RSA exponent must be invertible modulo p - 1: gcd(p - 1, e) == 1.
        let cand1 = Zeroizing::new(cand.sub(&Bn::one())?);
        if !cand1.gcd(&e_bn).is_one() {
            continue;
        }

        // Cheap trial division before the expensive test.
        if primes.iter().any(|&p| cand.rem_small(p) == 0) {
            continue;
        }

        if is_probable_prime(&cand, mr_rounds(bits), rng)? {
            return Ok(core::mem::replace(&mut *cand, Bn::zero()));
        }
    }
}

/// Miller-Rabin probabilistic primality test (FIPS 186-4 C.3.1).
pub fn is_probable_prime(n: &Bn, rounds: usize, rng: &mut impl CryptoRng) -> CryptoResult<bool> {
    if n.lt(&Bn::from_u64(3)) || n.is_even() {
        return Ok(false);
    }

    let n1 = Zeroizing::new(n.sub(&Bn::one())?);
    // n1 = 2^s * d with d odd.
    let mut s = 0usize;
    let mut d = Zeroizing::new((*n1).clone());
    while d.is_even() {
        d.shr1();
        s += 1;
    }
    // Witness range: [2, n - 2].
    let range = Zeroizing::new(n1.sub(&Bn::one())?.sub(&Bn::one())?); // n - 3

    // Montgomery setup depends only on the public modulus, so it is
    // hoisted out of the witness loop.
    let mont = crate::internal::bn::Montgomery::new(n)?;
    let one_m = Zeroizing::new(mont.to_mont(&Bn::one()));
    let n1_m = Zeroizing::new(mont.to_mont(&n1));

    'rounds: for _ in 0..rounds {
        let mut buf = Zeroizing::new(alloc::vec![0u8; n.byte_len() + 8]);
        rng.try_fill_bytes(&mut buf)?;
        let witness = Zeroizing::new(
            Bn::from_be_bytes(&buf)
                .modulus(&range)
                .add(&Bn::from_u64(2)),
        );

        // Run the whole exponentiation in Montgomery form so the
        // squarings avoid general division.
        let mut x = Zeroizing::new(mont.pow(&mont.to_mont(&witness), &d));
        if *x == *one_m || *x == *n1_m {
            continue;
        }
        for _ in 0..s.saturating_sub(1) {
            *x = mont.mul(&x, &x);
            if *x == *n1_m {
                continue 'rounds;
            }
            if *x == *one_m {
                return Ok(false);
            }
        }
        return Ok(false);
    }
    Ok(true)
}
