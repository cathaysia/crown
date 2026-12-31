use wasm_bindgen::prelude::*;

/// Maximum derived key length accepted by unbounded-output KDF wrappers (1 MiB)
/// to prevent untrusted JS callers from triggering WASM OOM traps.
const MAX_KDF_OUTPUT_LEN: usize = 1024 * 1024;

/// Cap PBKDF2 work so an untrusted page cannot pin a browser tab.
const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

/// RFC 5869 §2.3 maximum output length for HKDF-SHA256 (`255 * HashLen`).
const HKDF_SHA256_MAX_LEN: usize = 255 * 32;

/// Exact IEEE-754 representation of `2^64`.
const U64_UPPER_BOUND: f64 = 18_446_744_073_709_551_616.0;

fn checked_u64_from_f64(value: f64, name: &str) -> Result<u64, String> {
    if !value.is_finite() || value < 0.0 || value >= U64_UPPER_BOUND {
        return Err(format!(
            "{name} must be a finite non-negative number within u64 range"
        ));
    }
    Ok(value as u64)
}

fn pbkdf2_inner(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
) -> Result<Vec<u8>, String> {
    if iterations == 0 {
        return Err("pbkdf2: iterations must be > 0".to_string());
    }
    if iterations > MAX_PBKDF2_ITERATIONS {
        return Err(format!(
            "pbkdf2: iterations must be <= {MAX_PBKDF2_ITERATIONS}"
        ));
    }
    if length > MAX_KDF_OUTPUT_LEN {
        return Err(format!(
            "pbkdf2: requested length {length} exceeds maximum {MAX_KDF_OUTPUT_LEN}"
        ));
    }
    Ok(crown::password::pbkdf2::key(
        password,
        salt,
        iterations,
        length,
        crown::hash::sha256::new256,
    ))
}

fn hkdf_inner(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, String> {
    if length > HKDF_SHA256_MAX_LEN {
        return Err(format!(
            "hkdf: requested length {length} exceeds RFC 5869 maximum ({HKDF_SHA256_MAX_LEN} bytes)"
        ));
    }
    let mut out = vec![0u8; length];
    crown::kdf::hkdf::derive(crown::hash::sha256::new256, ikm, salt, info, &mut out)
        .map_err(|e| format!("{e:?}"))?;
    Ok(out)
}

fn tls1_prf_inner(secret: &[u8], seed: &[u8], length: usize) -> Result<Vec<u8>, String> {
    if length > MAX_KDF_OUTPUT_LEN {
        return Err(format!(
            "tls1_prf: requested length {length} exceeds maximum {MAX_KDF_OUTPUT_LEN}"
        ));
    }
    crown::hazmat::kdf::tls1_prf::derive(
        crown::envelope::EvpHash::new_sha256_hmac,
        secret,
        seed,
        length,
    )
    .map_err(|e| format!("{e:?}"))
}

fn sskdf_inner(secret: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, String> {
    if length > MAX_KDF_OUTPUT_LEN {
        return Err(format!(
            "sskdf: requested length {length} exceeds maximum {MAX_KDF_OUTPUT_LEN}"
        ));
    }
    crown::hazmat::kdf::sskdf::derive_hash(
        crown::envelope::EvpHash::new_sha256,
        secret,
        info,
        length,
    )
    .map_err(|e| format!("{e:?}"))
}

fn x963_kdf_inner(secret: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, String> {
    if length > MAX_KDF_OUTPUT_LEN {
        return Err(format!(
            "x963_kdf: requested length {length} exceeds maximum {MAX_KDF_OUTPUT_LEN}"
        ));
    }
    crown::hazmat::kdf::sskdf::x963_derive_hash(
        crown::envelope::EvpHash::new_sha256,
        secret,
        info,
        length,
    )
    .map_err(|e| format!("{e:?}"))
}

/// RFC 4226 §5.4 dynamic truncation for 10-digit HOTP without overflowing
/// `10u32.pow(10)` (a 31-bit integer is always `< 2^31 < 10^10`).
fn hotp_10_digits(key: &[u8], counter: u64) -> u32 {
    use crown::core::Update;
    use crown::hazmat::hash::Sha1;
    use crown::mac::{hmac::HMAC, Mac};

    let mut mac = HMAC::new(Sha1::new, key);
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32)
}

fn hotp_inner(key: &[u8], counter: f64, digits: usize) -> Result<u32, String> {
    if !(6..=10).contains(&digits) {
        return Err("hotp: digits must be in 6..=10".to_string());
    }
    let counter = checked_u64_from_f64(counter, "counter")?;
    if digits == 10 {
        return Ok(hotp_10_digits(key, counter));
    }
    Ok(crown::otp::hotp(key, counter, digits))
}

fn totp_inner(key: &[u8], time: f64, step: f64, digits: usize, t0: f64) -> Result<u32, String> {
    if !(6..=10).contains(&digits) {
        return Err("totp: digits must be in 6..=10".to_string());
    }
    let time = checked_u64_from_f64(time, "time")?;
    let step = checked_u64_from_f64(step, "step")?;
    if step == 0 {
        return Err("totp: step must be > 0".to_string());
    }
    let t0 = checked_u64_from_f64(t0, "t0")?;
    if digits == 10 {
        let t = time.saturating_sub(t0) / step;
        return Ok(hotp_10_digits(key, t));
    }
    Ok(crown::otp::totp(key, time, step, digits, t0))
}

/// PBKDF2-HMAC-SHA256.
#[wasm_bindgen]
pub fn pbkdf2(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
) -> Result<Vec<u8>, JsValue> {
    pbkdf2_inner(password, salt, iterations, length).map_err(|e| JsValue::from_str(&e))
}

/// HKDF-Extract + Expand with SHA-256. `info` may be empty.
#[wasm_bindgen]
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, JsValue> {
    hkdf_inner(ikm, salt, info, length).map_err(|e| JsValue::from_str(&e))
}

/// TLS 1.2 PRF with SHA-256. `seed` is the label+seed material.
#[wasm_bindgen]
pub fn tls1_prf(secret: &[u8], seed: &[u8], length: usize) -> Result<Vec<u8>, JsValue> {
    tls1_prf_inner(secret, seed, length).map_err(|e| JsValue::from_str(&e))
}

/// SSKDF (hash-based) with SHA-256.
#[wasm_bindgen]
pub fn sskdf(secret: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, JsValue> {
    sskdf_inner(secret, info, length).map_err(|e| JsValue::from_str(&e))
}

/// X963KDF with SHA-256.
#[wasm_bindgen]
pub fn x963_kdf(secret: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, JsValue> {
    x963_kdf_inner(secret, info, length).map_err(|e| JsValue::from_str(&e))
}

/// HOTP (RFC 4226).
#[wasm_bindgen]
pub fn hotp(key: &[u8], counter: f64, digits: usize) -> Result<u32, JsValue> {
    hotp_inner(key, counter, digits).map_err(|e| JsValue::from_str(&e))
}

/// TOTP (RFC 6238).
#[wasm_bindgen]
pub fn totp(key: &[u8], time: f64, step: f64, digits: usize, t0: f64) -> Result<u32, JsValue> {
    totp_inner(key, time, step, digits, t0).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn hotp_and_totp_validate_parameters_instead_of_trapping() {
        // RFC 4226 Appendix D counter 0: 31-bit value 0x4c93cf18 = 1_284_755_224.
        assert_eq!(hotp(RFC_SECRET, 0.0, 6).unwrap(), 755_224);
        assert_eq!(hotp(RFC_SECRET, 0.0, 10).unwrap(), 1_284_755_224);
        // RFC 6238 Appendix B time 59, step 30, t0 0 -> counter 1: 8-digit 94287082,
        // 6-digit 287082, 10-digit 1_094_287_082.
        assert_eq!(totp(RFC_SECRET, 59.0, 30.0, 6, 0.0).unwrap(), 287_082);
        assert_eq!(totp(RFC_SECRET, 59.0, 30.0, 8, 0.0).unwrap(), 94_287_082);
        assert_eq!(
            totp(RFC_SECRET, 59.0, 30.0, 10, 0.0).unwrap(),
            1_094_287_082
        );

        for bad_digits in [0, 5, 11, usize::MAX] {
            assert_eq!(
                hotp_inner(RFC_SECRET, 0.0, bad_digits).unwrap_err(),
                "hotp: digits must be in 6..=10"
            );
            assert_eq!(
                totp_inner(RFC_SECRET, 59.0, 30.0, bad_digits, 0.0).unwrap_err(),
                "totp: digits must be in 6..=10"
            );
        }

        for zero_step in [0.0, 0.5] {
            assert_eq!(
                totp_inner(RFC_SECRET, 59.0, zero_step, 6, 0.0).unwrap_err(),
                "totp: step must be > 0"
            );
        }

        for bad_step in [
            -30.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            U64_UPPER_BOUND,
        ] {
            assert_eq!(
                totp_inner(RFC_SECRET, 59.0, bad_step, 6, 0.0).unwrap_err(),
                "step must be a finite non-negative number within u64 range"
            );
        }

        for bad_num in [-1.0, f64::NAN, f64::INFINITY, U64_UPPER_BOUND] {
            assert_eq!(
                hotp_inner(RFC_SECRET, bad_num, 6).unwrap_err(),
                "counter must be a finite non-negative number within u64 range"
            );
            assert_eq!(
                totp_inner(RFC_SECRET, bad_num, 30.0, 6, 0.0).unwrap_err(),
                "time must be a finite non-negative number within u64 range"
            );
            assert_eq!(
                totp_inner(RFC_SECRET, 59.0, 30.0, 6, bad_num).unwrap_err(),
                "t0 must be a finite non-negative number within u64 range"
            );
        }
    }

    #[test]
    fn kdf_wrappers_enforce_output_bounds_before_allocating() {
        // HKDF RFC 5869 limit: 255 * 32 = 8160 bytes; compare outputs against crown.
        let mut expected_hkdf = [0u8; 32];
        crown::kdf::hkdf::derive(
            crown::hash::sha256::new256,
            b"ikm",
            b"salt",
            b"info",
            &mut expected_hkdf,
        )
        .unwrap();
        assert_eq!(hkdf(b"ikm", b"salt", b"info", 32).unwrap(), expected_hkdf);
        assert_eq!(hkdf(b"ikm", b"salt", b"info", 0).unwrap(), Vec::<u8>::new());

        let mut expected_max_hkdf = vec![0u8; HKDF_SHA256_MAX_LEN];
        crown::kdf::hkdf::derive(
            crown::hash::sha256::new256,
            b"ikm",
            b"salt",
            b"info",
            &mut expected_max_hkdf,
        )
        .unwrap();
        assert_eq!(
            hkdf_inner(b"ikm", b"salt", b"info", HKDF_SHA256_MAX_LEN).unwrap(),
            expected_max_hkdf
        );
        assert_eq!(
            hkdf_inner(b"ikm", b"salt", b"info", HKDF_SHA256_MAX_LEN + 1).unwrap_err(),
            format!(
                "hkdf: requested length {} exceeds RFC 5869 maximum ({HKDF_SHA256_MAX_LEN} bytes)",
                HKDF_SHA256_MAX_LEN + 1
            )
        );
        assert_eq!(
            hkdf_inner(b"ikm", b"salt", b"info", usize::MAX).unwrap_err(),
            format!(
                "hkdf: requested length {} exceeds RFC 5869 maximum ({HKDF_SHA256_MAX_LEN} bytes)",
                usize::MAX
            )
        );

        // PBKDF2: iterations > 0 and length <= MAX_KDF_OUTPUT_LEN.
        let expected_pbkdf2 =
            crown::password::pbkdf2::key(b"password", b"salt", 2, 32, crown::hash::sha256::new256);
        assert_eq!(
            pbkdf2(b"password", b"salt", 2, 32).unwrap(),
            expected_pbkdf2
        );
        assert_eq!(
            pbkdf2(b"password", b"salt", 1, 0).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            pbkdf2_inner(b"password", b"salt", 0, 32).unwrap_err(),
            "pbkdf2: iterations must be > 0"
        );
        assert_eq!(
            pbkdf2_inner(b"password", b"salt", MAX_PBKDF2_ITERATIONS + 1, 32).unwrap_err(),
            format!("pbkdf2: iterations must be <= {MAX_PBKDF2_ITERATIONS}")
        );
        assert_eq!(
            pbkdf2_inner(b"password", b"salt", 1, MAX_KDF_OUTPUT_LEN + 1).unwrap_err(),
            format!(
                "pbkdf2: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                MAX_KDF_OUTPUT_LEN + 1
            )
        );
        assert_eq!(
            pbkdf2_inner(b"password", b"salt", 1, usize::MAX).unwrap_err(),
            format!(
                "pbkdf2: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                usize::MAX
            )
        );

        // TLS 1.2 PRF: exact output match, 0-length error, and pre-allocation cap.
        let expected_tls = crown::hazmat::kdf::tls1_prf::derive(
            crown::envelope::EvpHash::new_sha256_hmac,
            b"secret",
            b"seed",
            32,
        )
        .unwrap();
        assert_eq!(tls1_prf(b"secret", b"seed", 32).unwrap(), expected_tls);
        assert_eq!(
            tls1_prf_inner(b"secret", b"seed", 0).unwrap_err(),
            "InvalidLength"
        );
        assert_eq!(
            tls1_prf_inner(b"secret", b"seed", MAX_KDF_OUTPUT_LEN + 1).unwrap_err(),
            format!(
                "tls1_prf: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                MAX_KDF_OUTPUT_LEN + 1
            )
        );
        assert_eq!(
            tls1_prf_inner(b"secret", b"seed", usize::MAX).unwrap_err(),
            format!(
                "tls1_prf: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                usize::MAX
            )
        );

        // SSKDF: exact output match, 0-length error, and pre-allocation cap.
        let expected_sskdf = crown::hazmat::kdf::sskdf::derive_hash(
            crown::envelope::EvpHash::new_sha256,
            b"secret",
            b"info",
            32,
        )
        .unwrap();
        assert_eq!(sskdf(b"secret", b"info", 32).unwrap(), expected_sskdf);
        assert_eq!(
            sskdf_inner(b"secret", b"info", 0).unwrap_err(),
            "InvalidLength"
        );
        assert_eq!(
            sskdf_inner(b"secret", b"info", MAX_KDF_OUTPUT_LEN + 1).unwrap_err(),
            format!(
                "sskdf: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                MAX_KDF_OUTPUT_LEN + 1
            )
        );
        assert_eq!(
            sskdf_inner(b"secret", b"info", usize::MAX).unwrap_err(),
            format!(
                "sskdf: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                usize::MAX
            )
        );

        // X9.63 KDF: exact output match, 0-length error, and pre-allocation cap.
        let expected_x963 = crown::hazmat::kdf::sskdf::x963_derive_hash(
            crown::envelope::EvpHash::new_sha256,
            b"secret",
            b"info",
            32,
        )
        .unwrap();
        assert_eq!(x963_kdf(b"secret", b"info", 32).unwrap(), expected_x963);
        assert_eq!(
            x963_kdf_inner(b"secret", b"info", 0).unwrap_err(),
            "InvalidLength"
        );
        assert_eq!(
            x963_kdf_inner(b"secret", b"info", MAX_KDF_OUTPUT_LEN + 1).unwrap_err(),
            format!(
                "x963_kdf: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                MAX_KDF_OUTPUT_LEN + 1
            )
        );
        assert_eq!(
            x963_kdf_inner(b"secret", b"info", usize::MAX).unwrap_err(),
            format!(
                "x963_kdf: requested length {} exceeds maximum {MAX_KDF_OUTPUT_LEN}",
                usize::MAX
            )
        );
    }
}
