//! HOTP (RFC 4226) and TOTP (RFC 6238).

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha1::new as new_sha1;
use crate::hash::sha256::new256;
use crate::hash::sha512::new512;
use crate::hash::Hash;
use crate::mac::hmac::HMAC;
use zeroize::Zeroizing;

/// Dynamic truncation per RFC 4226 §5.4 and RFC 6238 §4.
fn dynamic_truncate<const N: usize>(mac: &[u8; N], digits: usize) -> CryptoResult<u32> {
    if !(6..=10).contains(&digits) {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::OutOfRange,
        ));
    }
    let offset = (mac[N - 1] & 0x0f) as usize;
    let bin = ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    // Compute the modulus in u64 so `10^10` never overflows u32.
    Ok(((bin as u64) % 10u64.pow(digits as u32)) as u32)
}

fn hmac_counter<const N: usize, H, F>(hash_fn: F, key: &[u8], counter: u64) -> Zeroizing<[u8; N]>
where
    H: Hash<N>,
    F: Fn() -> H,
{
    let msg = counter.to_be_bytes();
    let mut mac = HMAC::new(hash_fn, key);
    mac.update(&msg);
    Zeroizing::new(mac.finalize())
}

/// Fallible HOTP: HMAC-SHA-1 One-Time Password with dynamic truncation (RFC 4226 §5).
///
/// `digits` must be in `6..=10`.
pub fn try_hotp(key: &[u8], counter: u64, digits: usize) -> CryptoResult<u32> {
    let mac = hmac_counter(new_sha1, key, counter);
    dynamic_truncate(&mac, digits)
}

/// HOTP: HMAC-based One-Time Password with dynamic truncation (RFC 4226 §5).
/// `digits` is the number of decimal digits to return (`6..=10`).
///
/// # Panics
///
/// Panics if `digits` is not in `6..=10`. Prefer [`try_hotp`] for fallible handling.
#[must_use]
pub fn hotp(key: &[u8], counter: u64, digits: usize) -> u32 {
    try_hotp(key, counter, digits).expect("digits must be in 6..=10")
}

/// Fallible TOTP using HMAC-SHA-1 (RFC 6238 §4).
///
/// `time` is the current Unix timestamp, `step` is the time step `X` (> 0, default 30),
/// `digits` is the OTP length (`6..=10`), and `t0` is the epoch offset (default 0).
pub fn try_totp(key: &[u8], time: u64, step: u64, digits: usize, t0: u64) -> CryptoResult<u32> {
    if step == 0 {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::OutOfRange,
        ));
    }
    let t = time.saturating_sub(t0) / step;
    try_hotp(key, t, digits)
}

/// Fallible TOTP using HMAC-SHA-256 (RFC 6238 §4).
pub fn try_totp_sha256(
    key: &[u8],
    time: u64,
    step: u64,
    digits: usize,
    t0: u64,
) -> CryptoResult<u32> {
    if step == 0 {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::OutOfRange,
        ));
    }
    let t = time.saturating_sub(t0) / step;
    let mac = hmac_counter(new256, key, t);
    dynamic_truncate(&mac, digits)
}

/// Fallible TOTP using HMAC-SHA-512 (RFC 6238 §4).
pub fn try_totp_sha512(
    key: &[u8],
    time: u64,
    step: u64,
    digits: usize,
    t0: u64,
) -> CryptoResult<u32> {
    if step == 0 {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::OutOfRange,
        ));
    }
    let t = time.saturating_sub(t0) / step;
    let mac = hmac_counter(new512, key, t);
    dynamic_truncate(&mac, digits)
}

/// TOTP: Time-based One-Time Password (RFC 6238 §4, HMAC-SHA-1).
/// `time` is the current Unix time, `step` the time step X (default 30),
/// `digits` the OTP length (`6..=10`), `t0` the Unix time to start counting steps (default 0).
///
/// # Panics
///
/// Panics if `step == 0` or `digits` is not in `6..=10`. Prefer [`try_totp`].
#[must_use]
pub fn totp(key: &[u8], time: u64, step: u64, digits: usize, t0: u64) -> u32 {
    try_totp(key, time, step, digits, t0).expect("step must be > 0 and digits in 6..=10")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4226 Appendix D / RFC 6238 Appendix B SHA-1 secret: ASCII "12345678901234567890"
    const RFC_SECRET: &[u8] = b"12345678901234567890";
    /// RFC 6238 Appendix B SHA-256 secret (32 bytes)
    const RFC_SECRET_SHA256: &[u8] = b"12345678901234567890123456789012";
    /// RFC 6238 Appendix B SHA-512 secret (64 bytes)
    const RFC_SECRET_SHA512: &[u8] =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    /// RFC 4226 Appendix D expected 6-digit HOTP values for counters 0..9.
    const RFC4226_D: [u32; 10] = [
        755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
    ];

    #[test]
    fn hotp_rfc4226_appendix_d() {
        for (i, &expected) in RFC4226_D.iter().enumerate() {
            let got = hotp(RFC_SECRET, i as u64, 6);
            assert_eq!(got, expected, "counter {}", i);
            assert_eq!(try_hotp(RFC_SECRET, i as u64, 6), Ok(expected));
        }
    }

    #[test]
    fn hotp_10_digits_does_not_overflow() {
        // RFC 4226 Appendix D counter 0: Snum = 0x4c93cf18 = 1284755224
        assert_eq!(hotp(RFC_SECRET, 0, 10), 1_284_755_224);
        assert_eq!(try_hotp(RFC_SECRET, 0, 10), Ok(1_284_755_224));
        // Check all counters 0..10 with 10 digits finish without overflow and match mod 10^6.
        for (i, &expected6) in RFC4226_D.iter().enumerate() {
            let got10 = hotp(RFC_SECRET, i as u64, 10);
            assert_eq!(got10 % 1_000_000, expected6);
        }
    }

    /// RFC 6238 Appendix B: 8-digit TOTP, step=30, t0=0, HMAC-SHA-1.
    const RFC6238_B: [(u64, u32); 6] = [
        (59, 94287082),
        (1111111109, 7081804),
        (1111111111, 14050471),
        (1234567890, 89005924),
        (2000000000, 69279037),
        (20000000000, 65353130),
    ];

    /// RFC 6238 Appendix B: 8-digit TOTP, step=30, t0=0, HMAC-SHA-256.
    const RFC6238_B_SHA256: [(u64, u32); 6] = [
        (59, 46119246),
        (1111111109, 68084774),
        (1111111111, 67062674),
        (1234567890, 91819424),
        (2000000000, 90698825),
        (20000000000, 77737706),
    ];

    /// RFC 6238 Appendix B: 8-digit TOTP, step=30, t0=0, HMAC-SHA-512.
    const RFC6238_B_SHA512: [(u64, u32); 6] = [
        (59, 90693936),
        (1111111109, 25091201),
        (1111111111, 99943326),
        (1234567890, 93441116),
        (2000000000, 38618901),
        (20000000000, 47863826),
    ];

    #[test]
    fn totp_rfc6238_appendix_b_all_hashes() {
        for &(t, expected) in RFC6238_B.iter() {
            assert_eq!(totp(RFC_SECRET, t, 30, 8, 0), expected, "sha1 time {t}");
            assert_eq!(try_totp(RFC_SECRET, t, 30, 8, 0), Ok(expected));
        }
        for &(t, expected) in RFC6238_B_SHA256.iter() {
            assert_eq!(
                try_totp_sha256(RFC_SECRET_SHA256, t, 30, 8, 0),
                Ok(expected),
                "sha256 time {t}"
            );
        }
        for &(t, expected) in RFC6238_B_SHA512.iter() {
            assert_eq!(
                try_totp_sha512(RFC_SECRET_SHA512, t, 30, 8, 0),
                Ok(expected),
                "sha512 time {t}"
            );
        }
    }

    #[test]
    fn try_otp_rejects_invalid_params() {
        assert_eq!(
            try_hotp(RFC_SECRET, 0, 5),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange
            ))
        );
        assert_eq!(
            try_hotp(RFC_SECRET, 0, 11),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange
            ))
        );
        assert_eq!(
            try_totp(RFC_SECRET, 59, 0, 6, 0),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange
            ))
        );
        assert_eq!(
            try_totp_sha256(RFC_SECRET_SHA256, 59, 0, 8, 0),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange
            ))
        );
        assert_eq!(
            try_totp_sha512(RFC_SECRET_SHA512, 59, 0, 8, 0),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange
            ))
        );
    }

    #[test]
    fn totp_step_changes() {
        let k = b"secret";
        assert_ne!(totp(k, 59, 30, 8, 0), totp(k, 90, 30, 8, 0));
    }

    #[test]
    fn totp_t0_shifts() {
        let k = b"secret";
        assert_ne!(totp(k, 100, 30, 8, 0), totp(k, 100, 30, 8, 45));
    }
}
