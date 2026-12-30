//! Extended Wycheproof test vector suites covering:
//! - ECDSA (P-256/P-384/P-521, DER and IEEE P1363)
//! - ECDH (P-256/P-384/P-521, raw SEC1 EC points and DER SubjectPublicKeyInfo)
//! - X25519 and X448
//! - Ed448 (standard and strict verification)
//! - AES-GCM-SIV
//! - AES-KW (RFC 3394) and AES-KWP (RFC 5649)
//! - PBKDF2-HMAC-{SHA1, SHA224, SHA256, SHA384, SHA512}
//! - ML-KEM (512, 768, 1024 — decaps + ModulusOverflow public key rejection)
//! - ML-DSA (44, 65, 87 — sign from seed, sign from sk, and verify valid/invalid)

use crown::aead::{Aead, AesGcmSiv};
use crown::ecdh::{EcdhPrivateKey, EcdhPublicKey};
use crown::ecdsa::{CurveId, DigestId, EcdsaPublicKey, EcdsaSignature};
use crown::ed448::{Ed448PublicKey, Ed448Signature};
use crown::error::CryptoError;
use crown::hash::{sha256, sha512};
use crown::hazmat::block::aes::Aes;
use crown::hazmat::hash::sha1;
use crown::hazmat::modes::kw::{key_unwrap, key_unwrap_padded, key_wrap, key_wrap_padded};
use crown::ml_dsa::{MlDsaPrivateKey, MlDsaPublicKey, MlDsaVariant};
use crown::ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant};
use crown::password::pbkdf2;
use crown::x25519::{X25519PrivateKey, X25519PublicKey};
use crown::x448::{X448PrivateKey, X448PublicKey};
use crown::x509::{PublicKey, SubjectPublicKeyInfo};
use serde_json::Value;

const V0_DIR: &str = "tests/wycheproof/data/testvectors";
const V1_DIR: &str = "tests/wycheproof/data/testvectors_v1";

fn load_json(dir: &str, file: &str) -> Value {
    let path = format!("{dir}/{file}");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read Wycheproof vector file {path}: {e}"));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse Wycheproof JSON {path}: {e}"))
}

fn hex_field(obj: &Value, key: &str) -> Vec<u8> {
    let s = obj[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field `{key}` in {obj}"));
    hex::decode(s).unwrap_or_else(|e| panic!("bad hex in `{key}`: {e}"))
}

fn opt_hex_field(obj: &Value, key: &str) -> Vec<u8> {
    match obj.get(key).and_then(Value::as_str) {
        Some(s) => hex::decode(s).unwrap_or_else(|e| panic!("bad hex in `{key}`: {e}")),
        None => Vec::new(),
    }
}

fn has_flag(tc: &Value, flag: &str) -> bool {
    tc.get("flags")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(flag)))
}

/// Strip leading ASN.1 sign-extension zero bytes from a big-endian private scalar
/// while preserving at least one byte.
fn trim_scalar_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes.iter().position(|&b| b != 0);
    match first_nz {
        Some(pos) => &bytes[pos..],
        None if !bytes.is_empty() => &bytes[bytes.len() - 1..],
        None => bytes,
    }
}

// ---------------------------------------------------------------------------
// ECDSA (DER & IEEE P1363) — P-256 / P-384 / P-521
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_ecdsa_der() {
    let cases = [
        (
            "ecdsa_secp256r1_sha256_test.json",
            CurveId::P256,
            DigestId::Sha256,
        ),
        (
            "ecdsa_secp384r1_sha384_test.json",
            CurveId::P384,
            DigestId::Sha384,
        ),
        (
            "ecdsa_secp521r1_sha512_test.json",
            CurveId::P521,
            DigestId::Sha512,
        ),
    ];

    for (file, curve, digest) in cases {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            let uncompressed = hex_field(&group["publicKey"], "uncompressed");
            let pk = EcdsaPublicKey::from_sec1_bytes(curve, &uncompressed)
                .unwrap_or_else(|e| panic!("{file}: failed to parse group public key: {e:?}"));

            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let sig_der = hex_field(tc, "sig");
                let result = tc["result"].as_str().unwrap();

                let verify_res = EcdsaSignature::from_der(&sig_der)
                    .and_then(|sig| pk.verify(digest, &msg, &sig));

                match result {
                    "valid" => {
                        assert!(
                            verify_res.is_ok(),
                            "{file} tc {tc_id}: valid DER signature rejected: {verify_res:?}"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            verify_res.is_err(),
                            "{file} tc {tc_id}: invalid DER signature accepted (comment={})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    "acceptable" => {
                        let _ = verify_res;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid > 0, "{file}: no valid vectors verified");
        assert!(invalid > 0, "{file}: no invalid vectors verified");
    }
}

#[test]
fn test_wycheproof_ecdsa_p1363() {
    let cases = [
        (
            "ecdsa_secp256r1_sha256_p1363_test.json",
            CurveId::P256,
            DigestId::Sha256,
        ),
        (
            "ecdsa_secp384r1_sha384_p1363_test.json",
            CurveId::P384,
            DigestId::Sha384,
        ),
        (
            "ecdsa_secp521r1_sha512_p1363_test.json",
            CurveId::P521,
            DigestId::Sha512,
        ),
    ];

    for (file, curve, digest) in cases {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            let uncompressed = hex_field(&group["publicKey"], "uncompressed");
            let pk = EcdsaPublicKey::from_sec1_bytes(curve, &uncompressed)
                .unwrap_or_else(|e| panic!("{file}: failed to parse group public key: {e:?}"));

            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let sig_raw = hex_field(tc, "sig");
                let result = tc["result"].as_str().unwrap();

                let verify_res = EcdsaSignature::from_fixed_bytes(curve, &sig_raw)
                    .and_then(|sig| pk.verify(digest, &msg, &sig));

                match result {
                    "valid" => {
                        assert!(
                            verify_res.is_ok(),
                            "{file} tc {tc_id}: valid P1363 signature rejected: {verify_res:?}"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            verify_res.is_err(),
                            "{file} tc {tc_id}: invalid P1363 signature accepted (comment={})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    "acceptable" => {
                        let _ = verify_res;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid > 0, "{file}: no valid vectors verified");
        assert!(invalid > 0, "{file}: no invalid vectors verified");
    }
}

// ---------------------------------------------------------------------------
// ECDH — P-256 / P-384 / P-521 (raw EC point and DER SubjectPublicKeyInfo)
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_ecdh_ecpoint() {
    let cases = [
        ("ecdh_secp256r1_ecpoint_test.json", CurveId::P256),
        ("ecdh_secp384r1_ecpoint_test.json", CurveId::P384),
        ("ecdh_secp521r1_ecpoint_test.json", CurveId::P521),
    ];

    for (file, curve) in cases {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut acceptable = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let pub_bytes = hex_field(tc, "public");
                let priv_bytes = hex_field(tc, "private");
                let expected = hex_field(tc, "shared");
                let result = tc["result"].as_str().unwrap();

                let priv_trimmed = trim_scalar_leading_zeros(&priv_bytes);
                let dh_res = EcdhPrivateKey::from_bytes(curve, priv_trimmed).and_then(|sk| {
                    let pk = EcdhPublicKey::from_sec1_bytes(curve, &pub_bytes)?;
                    sk.diffie_hellman(&pk)
                });

                match result {
                    "valid" => {
                        let ss = dh_res.unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: valid ECDH failed: {e:?}")
                        });
                        assert_eq!(
                            ss.as_bytes(),
                            expected.as_slice(),
                            "{file} tc {tc_id}: shared secret mismatch"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            dh_res.is_err(),
                            "{file} tc {tc_id}: invalid ECDH point accepted (comment={})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    "acceptable" => {
                        // `EcdhPublicKey::from_sec1_bytes` supports compressed SEC1 points (`0x02`/`0x03`),
                        // so compressed-point vectors must succeed and match `expected`.
                        if has_flag(tc, "CompressedPoint") || has_flag(tc, "CompressedPublic") {
                            let ss = dh_res.unwrap_or_else(|e| {
                                panic!("{file} tc {tc_id}: compressed SEC1 point must be accepted: {e:?}")
                            });
                            assert_eq!(
                                ss.as_bytes(),
                                expected.as_slice(),
                                "{file} tc {tc_id}: compressed ECDH produced wrong shared secret"
                            );
                        } else if let Ok(ss) = dh_res {
                            assert_eq!(
                                ss.as_bytes(),
                                expected.as_slice(),
                                "{file} tc {tc_id}: acceptable ECDH produced wrong shared secret"
                            );
                        }
                        acceptable += 1;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid > 0, "{file}: no valid vectors verified");
        assert!(invalid > 0, "{file}: no invalid vectors verified");
        let _ = acceptable;
    }
}

#[test]
fn test_wycheproof_ecdh_spki() {
    let cases = [
        ("ecdh_secp256r1_test.json", CurveId::P256),
        ("ecdh_secp384r1_test.json", CurveId::P384),
        ("ecdh_secp521r1_test.json", CurveId::P521),
    ];

    for (file, curve) in cases {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut acceptable = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let pub_der = hex_field(tc, "public");
                let priv_bytes = hex_field(tc, "private");
                let expected = hex_field(tc, "shared");
                let result = tc["result"].as_str().unwrap();

                let priv_trimmed = trim_scalar_leading_zeros(&priv_bytes);
                let dh_res = EcdhPrivateKey::from_bytes(curve, priv_trimmed).and_then(|sk| {
                    let spki = SubjectPublicKeyInfo::parse(&pub_der)?;
                    let PublicKey::Ec(ec_pk) = spki.public_key else {
                        return Err(crown::error::CryptoError::InvalidKey(
                            "ecdh: SPKI is not an EC key",
                        ));
                    };
                    if ec_pk.curve() != curve {
                        return Err(crown::error::CryptoError::InvalidKey(
                            "ecdh: SPKI curve mismatch",
                        ));
                    }
                    let ecdh_pk = EcdhPublicKey::from_sec1_bytes(curve, &ec_pk.to_sec1_bytes())?;
                    sk.diffie_hellman(&ecdh_pk)
                });

                match result {
                    "valid" => {
                        let ss = dh_res.unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: valid SPKI ECDH failed: {e:?}")
                        });
                        assert_eq!(
                            ss.as_bytes(),
                            expected.as_slice(),
                            "{file} tc {tc_id}: shared secret mismatch"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            dh_res.is_err(),
                            "{file} tc {tc_id}: invalid SPKI ECDH accepted (comment={})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    "acceptable" => {
                        // Explicit/unnamed curve parameters are strictly rejected by
                        // `SubjectPublicKeyInfo::parse`; compressed SEC1 points must succeed.
                        if has_flag(tc, "UnnamedCurve") {
                            assert!(
                                dh_res.is_err(),
                                "{file} tc {tc_id}: unnamed-curve SPKI unexpectedly accepted"
                            );
                        } else if has_flag(tc, "CompressedPoint")
                            || has_flag(tc, "CompressedPublic")
                        {
                            let ss = dh_res.unwrap_or_else(|e| {
                                panic!("{file} tc {tc_id}: compressed SPKI ECDH must be accepted: {e:?}")
                            });
                            assert_eq!(
                                ss.as_bytes(),
                                expected.as_slice(),
                                "{file} tc {tc_id}: compressed SPKI ECDH produced wrong shared secret"
                            );
                        } else if let Ok(ss) = dh_res {
                            assert_eq!(
                                ss.as_bytes(),
                                expected.as_slice(),
                                "{file} tc {tc_id}: acceptable SPKI ECDH produced wrong shared secret"
                            );
                        }
                        acceptable += 1;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid > 0, "{file}: no valid vectors verified");
        assert!(invalid > 0, "{file}: no invalid vectors verified");
        assert!(acceptable > 0, "{file}: no acceptable vectors verified");
    }
}

// ---------------------------------------------------------------------------
// X25519 & X448
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_x25519() {
    let file = "x25519_test.json";
    let root = load_json(V1_DIR, file);
    let mut valid = 0usize;
    let mut acceptable = 0usize;

    for group in root["testGroups"].as_array().unwrap() {
        for tc in group["tests"].as_array().unwrap() {
            let tc_id = tc["tcId"].as_u64().unwrap();
            let pub_bytes = hex_field(tc, "public");
            let priv_bytes = hex_field(tc, "private");
            let expected = hex_field(tc, "shared");
            let result = tc["result"].as_str().unwrap();

            let dh_res = X25519PrivateKey::from_slice(&priv_bytes).and_then(|sk| {
                let pk = X25519PublicKey::from_slice(&pub_bytes)?;
                sk.diffie_hellman(&pk)
            });

            match result {
                "valid" => {
                    let ss = dh_res.unwrap_or_else(|e| {
                        panic!("{file} tc {tc_id}: valid X25519 failed: {e:?}")
                    });
                    assert_eq!(
                        ss.as_bytes(),
                        expected.as_slice(),
                        "{file} tc {tc_id}: X25519 shared secret mismatch"
                    );
                    valid += 1;
                }
                "invalid" => {
                    assert!(
                        dh_res.is_err(),
                        "{file} tc {tc_id}: invalid X25519 accepted (comment={})",
                        tc["comment"]
                    );
                }
                "acceptable" => {
                    if has_flag(tc, "ZeroSharedSecret") || expected.iter().all(|&b| b == 0) {
                        assert!(
                            dh_res.is_err(),
                            "{file} tc {tc_id}: all-zero X25519 shared secret must be rejected"
                        );
                    } else {
                        let ss = dh_res.unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: non-zero acceptable X25519 failed: {e:?}")
                        });
                        assert_eq!(
                            ss.as_bytes(),
                            expected.as_slice(),
                            "{file} tc {tc_id}: acceptable X25519 shared secret mismatch"
                        );
                    }
                    acceptable += 1;
                }
                other => panic!("{file} tc {tc_id}: unexpected result {other}"),
            }
        }
    }

    assert!(valid > 200, "{file}: only {valid} valid vectors verified");
    assert!(
        acceptable > 200,
        "{file}: only {acceptable} acceptable vectors verified"
    );
}

#[test]
fn test_wycheproof_x448() {
    let file = "x448_test.json";
    let root = load_json(V1_DIR, file);
    let mut valid = 0usize;
    let mut invalid = 0usize;
    let mut acceptable = 0usize;

    for group in root["testGroups"].as_array().unwrap() {
        for tc in group["tests"].as_array().unwrap() {
            let tc_id = tc["tcId"].as_u64().unwrap();
            let pub_bytes = hex_field(tc, "public");
            let priv_bytes = hex_field(tc, "private");
            let expected = hex_field(tc, "shared");
            let result = tc["result"].as_str().unwrap();

            let dh_res = X448PrivateKey::from_slice(&priv_bytes).and_then(|sk| {
                let pk = X448PublicKey::from_slice(&pub_bytes)?;
                sk.diffie_hellman(&pk)
            });

            match result {
                "valid" => {
                    let ss = dh_res
                        .unwrap_or_else(|e| panic!("{file} tc {tc_id}: valid X448 failed: {e:?}"));
                    assert_eq!(
                        ss.as_bytes(),
                        expected.as_slice(),
                        "{file} tc {tc_id}: X448 shared secret mismatch"
                    );
                    valid += 1;
                }
                "invalid" => {
                    assert!(
                        dh_res.is_err(),
                        "{file} tc {tc_id}: invalid X448 accepted (comment={})",
                        tc["comment"]
                    );
                    invalid += 1;
                }
                "acceptable" => {
                    if has_flag(tc, "ZeroSharedSecret") || expected.iter().all(|&b| b == 0) {
                        assert!(
                            dh_res.is_err(),
                            "{file} tc {tc_id}: all-zero X448 shared secret must be rejected"
                        );
                    } else {
                        let ss = dh_res.unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: non-zero acceptable X448 failed: {e:?}")
                        });
                        assert_eq!(
                            ss.as_bytes(),
                            expected.as_slice(),
                            "{file} tc {tc_id}: acceptable X448 shared secret mismatch"
                        );
                    }
                    acceptable += 1;
                }
                other => panic!("{file} tc {tc_id}: unexpected result {other}"),
            }
        }
    }

    assert!(valid > 200, "{file}: only {valid} valid vectors verified");
    assert!(invalid > 0, "{file}: no invalid vectors verified");
    assert!(
        acceptable > 200,
        "{file}: only {acceptable} acceptable vectors verified"
    );
}

// ---------------------------------------------------------------------------
// Ed448
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_ed448() {
    let file = "ed448_test.json";
    let root = load_json(V1_DIR, file);
    let mut valid = 0usize;
    let mut invalid = 0usize;

    for group in root["testGroups"].as_array().unwrap() {
        let pk_bytes = hex_field(&group["publicKey"], "pk");
        let pk = Ed448PublicKey::from_slice(&pk_bytes)
            .unwrap_or_else(|e| panic!("{file}: failed to parse Ed448 public key: {e:?}"));

        for tc in group["tests"].as_array().unwrap() {
            let tc_id = tc["tcId"].as_u64().unwrap();
            let msg = hex_field(tc, "msg");
            let sig_bytes = hex_field(tc, "sig");
            let result = tc["result"].as_str().unwrap();

            let verify_res =
                Ed448Signature::from_slice(&sig_bytes).and_then(|sig| pk.verify(&msg, b"", &sig));
            let strict_res = Ed448Signature::from_slice(&sig_bytes)
                .and_then(|sig| pk.verify_strict(&msg, b"", &sig));

            match result {
                "valid" => {
                    assert!(
                        verify_res.is_ok(),
                        "{file} tc {tc_id}: valid Ed448 signature rejected: {verify_res:?}"
                    );
                    assert!(
                        strict_res.is_ok(),
                        "{file} tc {tc_id}: valid Ed448 signature rejected by verify_strict: {strict_res:?}"
                    );
                    valid += 1;
                }
                "invalid" => {
                    assert!(
                        verify_res.is_err(),
                        "{file} tc {tc_id}: invalid Ed448 signature accepted (comment={})",
                        tc["comment"]
                    );
                    assert!(
                        strict_res.is_err(),
                        "{file} tc {tc_id}: invalid Ed448 signature accepted by verify_strict"
                    );
                    invalid += 1;
                }
                other => panic!("{file} tc {tc_id}: unexpected result {other}"),
            }
        }
    }

    assert!(valid > 0, "{file}: no valid vectors verified");
    assert!(invalid > 0, "{file}: no invalid vectors verified");
}

// ---------------------------------------------------------------------------
// AES-GCM-SIV
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_aes_gcm_siv() {
    let file = "aes_gcm_siv_test.json";
    let root = load_json(V1_DIR, file);
    let mut valid = 0usize;
    let mut invalid = 0usize;

    for group in root["testGroups"].as_array().unwrap() {
        for tc in group["tests"].as_array().unwrap() {
            let tc_id = tc["tcId"].as_u64().unwrap();
            let key = hex_field(tc, "key");
            let iv = hex_field(tc, "iv");
            let aad = hex_field(tc, "aad");
            let msg = hex_field(tc, "msg");
            let ct = hex_field(tc, "ct");
            let tag = hex_field(tc, "tag");
            let result = tc["result"].as_str().unwrap();

            let cipher = AesGcmSiv::new(&key)
                .unwrap_or_else(|e| panic!("{file} tc {tc_id}: AesGcmSiv::new failed: {e:?}"));

            match result {
                "valid" => {
                    let mut sealed = msg.clone();
                    let got_tag = cipher
                        .seal_in_place_separate_tag(&mut sealed, &iv, &aad)
                        .unwrap_or_else(|e| panic!("{file} tc {tc_id}: seal failed: {e:?}"));
                    assert_eq!(sealed, ct, "{file} tc {tc_id}: ciphertext mismatch");
                    assert_eq!(
                        got_tag.as_slice(),
                        tag.as_slice(),
                        "{file} tc {tc_id}: tag mismatch"
                    );

                    cipher
                        .open_in_place_separate_tag(&mut sealed, &tag, &iv, &aad)
                        .unwrap_or_else(|e| panic!("{file} tc {tc_id}: open failed: {e:?}"));
                    assert_eq!(
                        sealed, msg,
                        "{file} tc {tc_id}: plaintext roundtrip mismatch"
                    );
                    valid += 1;
                }
                "invalid" => {
                    let mut buf = ct.clone();
                    assert!(
                        cipher
                            .open_in_place_separate_tag(&mut buf, &tag, &iv, &aad)
                            .is_err(),
                        "{file} tc {tc_id}: invalid AES-GCM-SIV accepted (comment={})",
                        tc["comment"]
                    );
                    invalid += 1;
                }
                other => panic!("{file} tc {tc_id}: unexpected result {other}"),
            }
        }
    }

    assert!(valid > 100, "{file}: only {valid} valid vectors verified");
    assert!(
        invalid > 50,
        "{file}: only {invalid} invalid vectors verified"
    );
}

// ---------------------------------------------------------------------------
// AES-KW (RFC 3394) & AES-KWP (RFC 5649)
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_aes_kw_and_kwp() {
    let kw_files = [(V0_DIR, "kw_test.json"), (V1_DIR, "aes_wrap_test.json")];
    for (dir, file) in kw_files {
        let root = load_json(dir, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let key = hex_field(tc, "key");
                let msg = hex_field(tc, "msg");
                let ct = hex_field(tc, "ct");
                let result = tc["result"].as_str().unwrap();

                let aes = Aes::new(&key).unwrap();
                match result {
                    "valid" => {
                        let wrapped = key_wrap(&aes, &msg).unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: key_wrap failed: {e:?}")
                        });
                        assert_eq!(wrapped, ct, "{file} tc {tc_id}: key_wrap mismatch");
                        let unwrapped = key_unwrap(&aes, &ct).unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: key_unwrap failed: {e:?}")
                        });
                        assert_eq!(unwrapped, msg, "{file} tc {tc_id}: key_unwrap mismatch");
                        valid += 1;
                    }
                    "invalid" => {
                        if ct.is_empty() {
                            // Wycheproof wrap-rejection vector (EmptyKey / ShortKey / WrongDataSize).
                            assert_eq!(
                                key_wrap(&aes, &msg).unwrap_err(),
                                CryptoError::InvalidLength,
                                "{file} tc {tc_id}: invalid AES-KW msg accepted by key_wrap"
                            );
                        } else {
                            let err = key_unwrap(&aes, &ct).unwrap_err();
                            if has_flag(tc, "ModifiedIv") {
                                assert_eq!(
                                    err,
                                    CryptoError::AuthenticationFailed,
                                    "{file} tc {tc_id}: expected AuthenticationFailed for ModifiedIv"
                                );
                            } else {
                                assert!(
                                    matches!(
                                        err,
                                        CryptoError::InvalidLength
                                            | CryptoError::AuthenticationFailed
                                    ),
                                    "{file} tc {tc_id}: unexpected AES-KW unwrap error {err:?}"
                                );
                            }
                        }
                        invalid += 1;
                    }
                    "acceptable" => {
                        if let Ok(unwrapped) = key_unwrap(&aes, &ct) {
                            assert_eq!(unwrapped, msg, "{file} tc {tc_id}: acceptable KW mismatch");
                        }
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid > 0, "{file}: no valid vectors verified");
        assert!(invalid > 0, "{file}: no invalid vectors verified");
    }

    let kwp_files = [(V0_DIR, "kwp_test.json"), (V1_DIR, "aes_kwp_test.json")];
    for (dir, file) in kwp_files {
        let root = load_json(dir, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let key = hex_field(tc, "key");
                let msg = hex_field(tc, "msg");
                let ct = hex_field(tc, "ct");
                let result = tc["result"].as_str().unwrap();

                let aes = Aes::new(&key).unwrap();
                match result {
                    "valid" => {
                        let wrapped = key_wrap_padded(&aes, &msg).unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: key_wrap_padded failed: {e:?}")
                        });
                        assert_eq!(wrapped, ct, "{file} tc {tc_id}: key_wrap_padded mismatch");
                        let unwrapped = key_unwrap_padded(&aes, &ct).unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: key_unwrap_padded failed: {e:?}")
                        });
                        assert_eq!(
                            unwrapped, msg,
                            "{file} tc {tc_id}: key_unwrap_padded mismatch"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        if ct.is_empty() {
                            assert_eq!(
                                key_wrap_padded(&aes, &msg).unwrap_err(),
                                CryptoError::InvalidLength,
                                "{file} tc {tc_id}: invalid AES-KWP msg accepted by key_wrap_padded"
                            );
                        } else {
                            let err = key_unwrap_padded(&aes, &ct).unwrap_err();
                            assert!(
                                matches!(
                                    err,
                                    CryptoError::InvalidLength
                                        | CryptoError::AuthenticationFailed
                                        | CryptoError::DecryptionFailed
                                ),
                                "{file} tc {tc_id}: unexpected AES-KWP unwrap error {err:?}"
                            );
                        }
                        invalid += 1;
                    }
                    "acceptable" => {
                        if let Ok(unwrapped) = key_unwrap_padded(&aes, &ct) {
                            assert_eq!(
                                unwrapped, msg,
                                "{file} tc {tc_id}: acceptable KWP mismatch"
                            );
                        }
                        if !msg.is_empty() {
                            if let Ok(wrapped) = key_wrap_padded(&aes, &msg) {
                                assert_eq!(
                                    wrapped, ct,
                                    "{file} tc {tc_id}: acceptable KWP wrap mismatch"
                                );
                            }
                        }
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid > 0, "{file}: no valid vectors verified");
        assert!(invalid > 0, "{file}: no invalid vectors verified");
    }
}

// ---------------------------------------------------------------------------
// PBKDF2-HMAC-{SHA1, SHA224, SHA256, SHA384, SHA512}
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_pbkdf2() {
    type DeriveFn = fn(&[u8], &[u8], u32, usize) -> Vec<u8>;
    let suites: &[(&str, DeriveFn)] = &[
        ("pbkdf2_hmacsha1_test.json", |p, s, it, len| {
            pbkdf2::key(p, s, it, len, sha1::new)
        }),
        ("pbkdf2_hmacsha224_test.json", |p, s, it, len| {
            pbkdf2::key(p, s, it, len, sha256::new224)
        }),
        ("pbkdf2_hmacsha256_test.json", |p, s, it, len| {
            pbkdf2::key(p, s, it, len, sha256::new256)
        }),
        ("pbkdf2_hmacsha384_test.json", |p, s, it, len| {
            pbkdf2::key(p, s, it, len, sha512::new384)
        }),
        ("pbkdf2_hmacsha512_test.json", |p, s, it, len| {
            pbkdf2::key(p, s, it, len, sha512::new512)
        }),
    ];

    for &(file, derive) in suites {
        let root = load_json(V1_DIR, file);
        let mut checked = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let iter = tc["iterationCount"].as_u64().unwrap();
                // Skip the single 16,777,216-iteration RFC 6070 stress case in SHA-1 so tests stay fast.
                if iter > 100_000 {
                    continue;
                }
                let password = hex_field(tc, "password");
                let salt = hex_field(tc, "salt");
                let dk_len = tc["dkLen"].as_u64().unwrap() as usize;
                let expected = hex_field(tc, "dk");
                assert_eq!(tc["result"].as_str().unwrap(), "valid");

                let got = derive(&password, &salt, iter as u32, dk_len);
                assert_eq!(
                    got, expected,
                    "{file} tc {tc_id}: PBKDF2 derived key mismatch"
                );
                checked += 1;
            }
        }

        assert!(
            checked >= 55,
            "{file}: only {checked} PBKDF2 vectors verified"
        );
    }
}

// ---------------------------------------------------------------------------
// ML-KEM (512 / 768 / 1024)
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_mlkem() {
    let file = "mlkem_test.json";
    let root = load_json(V1_DIR, file);
    let mut valid = 0usize;
    let mut invalid = 0usize;

    for group in root["testGroups"].as_array().unwrap() {
        let param_set = group["parameterSet"].as_str().unwrap();
        let variant = match param_set {
            "ML-KEM-512" => MlKemVariant::MlKem512,
            "ML-KEM-768" => MlKemVariant::MlKem768,
            "ML-KEM-1024" => MlKemVariant::MlKem1024,
            other => panic!("{file}: unknown ML-KEM parameterSet {other}"),
        };
        let group_type = group["type"].as_str().unwrap();

        for tc in group["tests"].as_array().unwrap() {
            let tc_id = tc["tcId"].as_u64().unwrap();
            let result = tc["result"].as_str().unwrap();

            match group_type {
                "MLKEMTest" => {
                    let seed = hex_field(tc, "seed");
                    let ek = hex_field(tc, "ek");
                    let ct = hex_field(tc, "c");
                    let expected_k = hex_field(tc, "K");
                    let seed_arr: [u8; 64] = seed
                        .try_into()
                        .unwrap_or_else(|_| panic!("{file} tc {tc_id}: seed len != 64"));

                    let sk = MlKemPrivateKey::from_seed(variant, &seed_arr).unwrap();
                    let pk = sk.public_key();
                    assert_eq!(
                        pk.to_bytes(),
                        ek.as_slice(),
                        "{file} tc {tc_id}: ek mismatch"
                    );
                    let parsed_pk = MlKemPublicKey::from_bytes(variant, &ek).unwrap();
                    assert_eq!(parsed_pk, pk);

                    let ss = sk.decapsulate(&ct).unwrap();
                    assert_eq!(
                        ss.as_bytes(),
                        expected_k.as_slice(),
                        "{file} tc {tc_id}: decaps shared secret mismatch"
                    );
                    assert_eq!(result, "valid");
                    valid += 1;
                }
                "MLKEMEncapsTest" => {
                    let ek = hex_field(tc, "ek");
                    let parse_res = MlKemPublicKey::from_bytes(variant, &ek);
                    if result == "invalid" {
                        assert!(
                            parse_res.is_err(),
                            "{file} tc {tc_id}: invalid ML-KEM public key accepted (flags={})",
                            tc["flags"]
                        );
                        invalid += 1;
                    } else {
                        let pk = parse_res.unwrap();
                        let m = hex_field(tc, "m");
                        let m_arr: [u8; 32] = m.try_into().unwrap();
                        let (ct, ss) = pk.encapsulate_deterministic(&m_arr).unwrap();
                        assert_eq!(ct, hex_field(tc, "c"));
                        assert_eq!(ss.as_bytes(), hex_field(tc, "K").as_slice());
                        valid += 1;
                    }
                }
                other => panic!("{file}: unexpected ML-KEM group type {other}"),
            }
        }
    }

    assert_eq!(valid, 3, "{file}: expected 3 valid ML-KEM vectors");
    assert_eq!(invalid, 36, "{file}: expected 36 invalid ML-KEM vectors");
}

// ---------------------------------------------------------------------------
// ML-DSA (44 / 65 / 87 — sign from seed, sign from sk, and verify)
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_mldsa_verify() {
    let files = [
        ("mldsa_44_verify_test.json", MlDsaVariant::MlDsa44),
        ("mldsa_65_verify_test.json", MlDsaVariant::MlDsa65),
        ("mldsa_87_verify_test.json", MlDsaVariant::MlDsa87),
    ];

    for (file, variant) in files {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            let pk_bytes = hex_field(group, "publicKey");
            let pk_res = MlDsaPublicKey::from_bytes(variant, &pk_bytes);

            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let ctx = opt_hex_field(tc, "ctx");
                let sig = hex_field(tc, "sig");
                let result = tc["result"].as_str().unwrap();

                let verify_res = pk_res
                    .as_ref()
                    .map_err(|e| *e)
                    .and_then(|pk| pk.verify(&msg, &ctx, &sig));

                match result {
                    "valid" => {
                        assert!(
                            verify_res.is_ok(),
                            "{file} tc {tc_id}: valid ML-DSA signature rejected: {verify_res:?}"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            verify_res.is_err(),
                            "{file} tc {tc_id}: invalid ML-DSA signature accepted (comment={}, flags={})",
                            tc["comment"],
                            tc["flags"]
                        );
                        invalid += 1;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid >= 50, "{file}: only {valid} valid verify vectors");
        assert!(
            invalid >= 15,
            "{file}: only {invalid} invalid verify vectors"
        );
    }
}

#[test]
fn test_wycheproof_mldsa_sign() {
    let seed_files = [
        ("mldsa_44_sign_seed_test.json", MlDsaVariant::MlDsa44),
        ("mldsa_65_seed_sign_test.json", MlDsaVariant::MlDsa65),
        ("mldsa_87_sign_seed_test.json", MlDsaVariant::MlDsa87),
    ];

    for (file, variant) in seed_files {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            let seed = hex_field(group, "privateSeed");
            let sk_res = <[u8; 32]>::try_from(seed.as_slice())
                .map_err(|_| crown::error::CryptoError::InvalidLength)
                .and_then(|s| MlDsaPrivateKey::from_seed(variant, &s));

            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let ctx = opt_hex_field(tc, "ctx");
                let expected_sig = hex_field(tc, "sig");
                let result = tc["result"].as_str().unwrap();

                let sign_res = sk_res
                    .as_ref()
                    .map_err(|e| *e)
                    .and_then(|sk| sk.sign(&msg, &ctx, None));

                match result {
                    "valid" => {
                        let got = sign_res.unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: valid ML-DSA seed sign failed: {e:?}")
                        });
                        assert_eq!(got, expected_sig, "{file} tc {tc_id}: signature mismatch");
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            sign_res.is_err(),
                            "{file} tc {tc_id}: invalid ML-DSA seed sign succeeded"
                        );
                        invalid += 1;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(valid >= 50, "{file}: only {valid} valid seed-sign vectors");
        assert!(invalid >= 1, "{file}: no invalid seed-sign vectors");
    }

    let noseed_files = [
        ("mldsa_44_sign_noseed_test.json", MlDsaVariant::MlDsa44),
        ("mldsa_65_noseed_sign_test.json", MlDsaVariant::MlDsa65),
        ("mldsa_87_sign_noseed_test.json", MlDsaVariant::MlDsa87),
    ];

    for (file, variant) in noseed_files {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for group in root["testGroups"].as_array().unwrap() {
            let sk_bytes = hex_field(group, "privateKey");
            let sk_res = MlDsaPrivateKey::from_bytes(variant, &sk_bytes);

            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let ctx = opt_hex_field(tc, "ctx");
                let expected_sig = hex_field(tc, "sig");
                let result = tc["result"].as_str().unwrap();

                let sign_res = sk_res
                    .as_ref()
                    .map_err(|e| *e)
                    .and_then(|sk| sk.sign(&msg, &ctx, None));

                match result {
                    "valid" => {
                        let got = sign_res.unwrap_or_else(|e| {
                            panic!("{file} tc {tc_id}: valid ML-DSA noseed sign failed: {e:?}")
                        });
                        assert_eq!(got, expected_sig, "{file} tc {tc_id}: signature mismatch");
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            sign_res.is_err(),
                            "{file} tc {tc_id}: invalid ML-DSA noseed sign succeeded (flags={})",
                            tc["flags"]
                        );
                        invalid += 1;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }

        assert!(
            valid >= 50,
            "{file}: only {valid} valid noseed-sign vectors"
        );
        assert!(invalid >= 1, "{file}: no invalid noseed-sign vectors");
    }
}
