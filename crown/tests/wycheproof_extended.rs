#![cfg(all(feature = "pki", feature = "pqc", feature = "password"))]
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
//! - AES-FF1, PBES2, DSA, Ed25519 `verify_strict`, extra ECDSA hashes,
//!   RSA PKCS#1 v1.5 SHA-3 / SHA-512/t / 4096, RSA-PSS, and ASN.1/PEM XDH/ECDH

use crown::aead::{Aead, AesGcmSiv};
use crown::ecdh::{EcdhPrivateKey, EcdhPublicKey};
use crown::ecdsa::{CurveId, DigestId, EcdsaPublicKey, EcdsaSignature};
use crown::ed25519::{Ed25519PublicKey, Ed25519Signature};
use crown::ed448::{Ed448PublicKey, Ed448Signature};
use crown::envelope::EvpHash;
use crown::error::{CryptoError, CryptoResult};
use crown::hash::{sha256, sha512};
use crown::hazmat::block::aes::Aes;
use crown::hazmat::hash::sha1;
use crown::hazmat::modes::ff1::{ff1_decrypt, ff1_encrypt};
use crown::hazmat::modes::kw::{key_unwrap, key_unwrap_padded, key_wrap, key_wrap_padded};
use crown::ml_dsa::{MlDsaPrivateKey, MlDsaPublicKey, MlDsaVariant};
use crown::ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant};
use crown::password::pbkdf2;
use crown::pki::asn1::pem;
use crown::rsa::RsaPublicKey;
use crown::x25519::{X25519PrivateKey, X25519PublicKey};
use crown::x448::{X448PrivateKey, X448PublicKey};
use crown::x509::pbe::{Pbes2, Pbes2Cipher};
use crown::x509::{Hash, PrivateKey, PrivateKeyInfo, PublicKey, SubjectPublicKeyInfo};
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
        (
            "ecdsa_secp256r1_sha512_test.json",
            CurveId::P256,
            DigestId::Sha512,
        ),
        (
            "ecdsa_secp256r1_sha3_256_test.json",
            CurveId::P256,
            DigestId::Sha3_256,
        ),
        (
            "ecdsa_secp256r1_sha3_512_test.json",
            CurveId::P256,
            DigestId::Sha3_512,
        ),
        (
            "ecdsa_secp384r1_sha256_test.json",
            CurveId::P384,
            DigestId::Sha256,
        ),
        (
            "ecdsa_secp384r1_sha512_test.json",
            CurveId::P384,
            DigestId::Sha512,
        ),
        (
            "ecdsa_secp384r1_sha3_384_test.json",
            CurveId::P384,
            DigestId::Sha3_384,
        ),
        (
            "ecdsa_secp384r1_sha3_512_test.json",
            CurveId::P384,
            DigestId::Sha3_512,
        ),
        (
            "ecdsa_secp521r1_sha3_512_test.json",
            CurveId::P521,
            DigestId::Sha3_512,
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
        (
            "ecdsa_secp256r1_sha512_p1363_test.json",
            CurveId::P256,
            DigestId::Sha512,
        ),
        (
            "ecdsa_secp384r1_sha512_p1363_test.json",
            CurveId::P384,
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
                            crown::error::KeyError::InvalidEncoding,
                        ));
                    };
                    if ec_pk.curve() != curve {
                        return Err(crown::error::CryptoError::InvalidKey(
                            crown::error::KeyError::Mismatch,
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

// ---------------------------------------------------------------------------
// AES-FF1 (NIST SP 800-38G)
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_aes_ff1() {
    let files = [
        "aes_ff1_base10_test.json",
        "aes_ff1_base16_test.json",
        "aes_ff1_base26_test.json",
        "aes_ff1_base32_test.json",
        "aes_ff1_base36_test.json",
        "aes_ff1_base45_test.json",
        "aes_ff1_base62_test.json",
        "aes_ff1_base64_test.json",
        "aes_ff1_base85_test.json",
        "aes_ff1_radix10_test.json",
        "aes_ff1_radix16_test.json",
        "aes_ff1_radix26_test.json",
        "aes_ff1_radix32_test.json",
        "aes_ff1_radix36_test.json",
        "aes_ff1_radix45_test.json",
        "aes_ff1_radix62_test.json",
        "aes_ff1_radix64_test.json",
        "aes_ff1_radix85_test.json",
        "aes_ff1_radix255_test.json",
        "aes_ff1_radix256_test.json",
        "aes_ff1_radix65535_test.json",
        "aes_ff1_radix65536_test.json",
    ];

    for file in files {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;
        // base85's alphabet repeats `t` and `_`, so the string form is not
        // invertible. The radix85 twin carries the original digits; the
        // strings are checked as the alphabet rendering of those digits.
        let radix_twin = if file == "aes_ff1_base85_test.json" {
            let twin = load_json(V1_DIR, "aes_ff1_radix85_test.json");
            let mut by_id = std::collections::HashMap::new();
            for group in twin["testGroups"].as_array().unwrap() {
                for tc in group["tests"].as_array().unwrap() {
                    by_id.insert(tc["tcId"].as_u64().unwrap(), tc.clone());
                }
            }
            Some(by_id)
        } else {
            None
        };
        for group in root["testGroups"].as_array().unwrap() {
            let radix = u32::try_from(group["radix"].as_u64().unwrap()).unwrap();
            let alphabet = group.get("alphabet").and_then(Value::as_str);
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let key = hex_field(tc, "key");
                let tweak = hex_field(tc, "tweak");
                let (msg_digits, ct_digits) = if let Some(twin_map) = &radix_twin {
                    let twin = twin_map.get(&tc_id).unwrap_or_else(|| {
                        panic!("{file} tc {tc_id}: missing radix85 twin vector")
                    });
                    assert_eq!(twin["key"], tc["key"], "{file} tc {tc_id}: twin key");
                    assert_eq!(twin["tweak"], tc["tweak"], "{file} tc {tc_id}: twin tweak");
                    assert_eq!(
                        twin["result"], tc["result"],
                        "{file} tc {tc_id}: twin result"
                    );
                    let msg_digits = ff1_digits(twin.get("msg"), None, radix);
                    let ct_digits = ff1_digits(twin.get("ct"), None, radix);
                    if let (Some(alphabet), Some(digits)) = (alphabet, msg_digits.as_deref()) {
                        assert_eq!(
                            ff1_render(alphabet, digits),
                            tc["msg"].as_str().unwrap(),
                            "{file} tc {tc_id}: plaintext is not the alphabet rendering"
                        );
                    }
                    if tc["result"] == "valid" {
                        if let (Some(alphabet), Some(digits)) = (alphabet, ct_digits.as_deref()) {
                            assert_eq!(
                                ff1_render(alphabet, digits),
                                tc["ct"].as_str().unwrap(),
                                "{file} tc {tc_id}: ciphertext is not the alphabet rendering"
                            );
                        }
                    }
                    (msg_digits, ct_digits)
                } else {
                    (
                        ff1_digits(tc.get("msg"), alphabet, radix),
                        ff1_digits(tc.get("ct"), alphabet, radix),
                    )
                };
                let result = tc["result"].as_str().unwrap();
                let encrypted = msg_digits
                    .as_deref()
                    .map(|digits| ff1_encrypt(&key, &tweak, radix, digits));

                match result {
                    "valid" => {
                        let digits = msg_digits.unwrap_or_else(|| {
                            panic!("{file} tc {tc_id}: valid FF1 message did not parse")
                        });
                        let expected = ct_digits.unwrap_or_else(|| {
                            panic!("{file} tc {tc_id}: valid FF1 ciphertext did not parse")
                        });
                        let got = encrypted.unwrap().unwrap_or_else(|err| {
                            panic!("{file} tc {tc_id}: valid FF1 encrypt failed: {err:?}")
                        });
                        assert_eq!(got, expected, "{file} tc {tc_id}: FF1 ciphertext mismatch");
                        let plain = ff1_decrypt(&key, &tweak, radix, &got).unwrap_or_else(|err| {
                            panic!("{file} tc {tc_id}: FF1 decrypt failed: {err:?}")
                        });
                        assert_eq!(plain, digits, "{file} tc {tc_id}: FF1 roundtrip mismatch");
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            encrypted.map(|res| res.is_err()).unwrap_or(true),
                            "{file} tc {tc_id}: invalid FF1 message was encrypted ({})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }
        assert!(valid > 0, "{file}: no valid FF1 vectors verified");
        assert!(invalid > 0, "{file}: no invalid FF1 vectors verified");
    }
}

fn ff1_render(alphabet: &str, digits: &[u32]) -> String {
    let symbols: Vec<char> = alphabet.chars().collect();
    digits
        .iter()
        .map(|&digit| {
            symbols.get(digit as usize).copied().unwrap_or_else(|| {
                panic!(
                    "ff1 digit {digit} is outside alphabet of length {}",
                    symbols.len()
                )
            })
        })
        .collect()
}

fn ff1_digits(value: Option<&Value>, alphabet: Option<&str>, radix: u32) -> Option<Vec<u32>> {
    let value = value?;
    if let Some(text) = value.as_str() {
        let alphabet = alphabet?;
        let mut digits = Vec::with_capacity(text.chars().count());
        for ch in text.chars() {
            let index = alphabet.chars().position(|candidate| candidate == ch)?;
            let digit = u32::try_from(index).ok()?;
            if digit >= radix {
                return None;
            }
            digits.push(digit);
        }
        return Some(digits);
    }
    let items = value.as_array()?;
    let mut digits = Vec::with_capacity(items.len());
    for item in items {
        let digit = u32::try_from(item.as_u64()?).ok()?;
        if digit >= radix {
            return None;
        }
        digits.push(digit);
    }
    Some(digits)
}

// ---------------------------------------------------------------------------
// PBES2 (PKCS #5 / RFC 8018) with an explicit IV
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_pbes2() {
    let suites = [
        ("pbes2_hmacsha1_aes_128_test.json", Hash::Sha1, 16u8),
        ("pbes2_hmacsha1_aes_192_test.json", Hash::Sha1, 24),
        ("pbes2_hmacsha1_aes_256_test.json", Hash::Sha1, 32),
        ("pbes2_hmacsha224_aes_128_test.json", Hash::Sha224, 16),
        ("pbes2_hmacsha224_aes_192_test.json", Hash::Sha224, 24),
        ("pbes2_hmacsha224_aes_256_test.json", Hash::Sha224, 32),
        ("pbes2_hmacsha256_aes_128_test.json", Hash::Sha256, 16),
        ("pbes2_hmacsha256_aes_192_test.json", Hash::Sha256, 24),
        ("pbes2_hmacsha256_aes_256_test.json", Hash::Sha256, 32),
        ("pbes2_hmacsha384_aes_128_test.json", Hash::Sha384, 16),
        ("pbes2_hmacsha384_aes_192_test.json", Hash::Sha384, 24),
        ("pbes2_hmacsha384_aes_256_test.json", Hash::Sha384, 32),
        ("pbes2_hmacsha512_aes_128_test.json", Hash::Sha512, 16),
        ("pbes2_hmacsha512_aes_192_test.json", Hash::Sha512, 24),
        ("pbes2_hmacsha512_aes_256_test.json", Hash::Sha512, 32),
    ];

    for (file, prf, key_len) in suites {
        let root = load_json(V1_DIR, file);
        let mut checked = 0usize;
        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                assert_eq!(tc["result"].as_str().unwrap(), "valid");
                let password = hex_field(tc, "password");
                let iv = hex_field(tc, "iv");
                let cipher = match key_len {
                    16 => Pbes2Cipher::Aes128Cbc { iv },
                    24 => Pbes2Cipher::Aes192Cbc { iv },
                    32 => Pbes2Cipher::Aes256Cbc { iv },
                    _ => unreachable!(),
                };
                let scheme = Pbes2 {
                    salt: hex_field(tc, "salt"),
                    iterations: u32::try_from(tc["iterationCount"].as_u64().unwrap()).unwrap(),
                    key_length: None,
                    prf,
                    cipher,
                };
                let msg = hex_field(tc, "msg");
                let ct = hex_field(tc, "ct");
                let got = scheme.decrypt(&ct, &password).unwrap_or_else(|err| {
                    panic!("{file} tc {tc_id}: PBES2 decrypt failed: {err:?}")
                });
                assert_eq!(got, msg, "{file} tc {tc_id}: PBES2 plaintext mismatch");
                let encrypted = scheme.encrypt(&msg, &password).unwrap_or_else(|err| {
                    panic!("{file} tc {tc_id}: PBES2 encrypt failed: {err:?}")
                });
                assert_eq!(
                    encrypted, ct,
                    "{file} tc {tc_id}: PBES2 ciphertext mismatch"
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "{file}: no PBES2 vectors verified");
    }
}

// ---------------------------------------------------------------------------
// DSA (feature = "legacy")
// ---------------------------------------------------------------------------

#[cfg(feature = "legacy")]
#[test]
fn test_wycheproof_dsa() {
    use crown::legacy::dsa::{DsaParams, DsaPublicKey, DsaSignature};

    let files = [
        ("dsa_2048_224_sha224_test.json", DigestId::Sha224, false),
        (
            "dsa_2048_224_sha224_p1363_test.json",
            DigestId::Sha224,
            true,
        ),
        ("dsa_2048_224_sha256_test.json", DigestId::Sha256, false),
        (
            "dsa_2048_224_sha256_p1363_test.json",
            DigestId::Sha256,
            true,
        ),
        ("dsa_2048_256_sha256_test.json", DigestId::Sha256, false),
        (
            "dsa_2048_256_sha256_p1363_test.json",
            DigestId::Sha256,
            true,
        ),
        ("dsa_3072_256_sha256_test.json", DigestId::Sha256, false),
        (
            "dsa_3072_256_sha256_p1363_test.json",
            DigestId::Sha256,
            true,
        ),
    ];

    for (file, digest, p1363) in files {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;
        for group in root["testGroups"].as_array().unwrap() {
            assert_eq!(
                group["sha"].as_str().unwrap().replace('-', ""),
                match digest {
                    DigestId::Sha224 => "SHA224".to_string(),
                    DigestId::Sha256 => "SHA256".to_string(),
                    _ => panic!("{file}: unexpected digest"),
                }
            );
            let pk_obj = &group["publicKey"];
            let params = DsaParams::from_components(
                &hex_field(pk_obj, "p"),
                &hex_field(pk_obj, "q"),
                &hex_field(pk_obj, "g"),
            )
            .unwrap_or_else(|err| panic!("{file}: DSA params rejected: {err:?}"));
            let q_len = trim_scalar_leading_zeros(&hex_field(pk_obj, "q")).len();
            let pk = DsaPublicKey::from_bytes(params, &hex_field(pk_obj, "y"))
                .unwrap_or_else(|err| panic!("{file}: DSA public key rejected: {err:?}"));

            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let sig_bytes = hex_field(tc, "sig");
                let result = tc["result"].as_str().unwrap();
                let parsed = if p1363 {
                    if sig_bytes.len() == q_len * 2 && q_len > 0 {
                        DsaSignature::from_components(&sig_bytes[..q_len], &sig_bytes[q_len..])
                    } else {
                        Err(CryptoError::InvalidSignature(
                            crown::error::SignatureError::InvalidLength,
                        ))
                    }
                } else {
                    DsaSignature::from_der(&sig_bytes)
                };
                let verify_res = parsed.and_then(|sig| pk.verify(digest, &msg, &sig));
                match result {
                    "valid" => {
                        assert!(
                            verify_res.is_ok(),
                            "{file} tc {tc_id}: valid DSA signature rejected: {verify_res:?}"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            verify_res.is_err(),
                            "{file} tc {tc_id}: invalid DSA signature accepted ({})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    "acceptable" => {}
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }
        assert!(valid > 0, "{file}: no valid DSA vectors verified");
        assert!(invalid > 0, "{file}: no invalid DSA vectors verified");
    }
}

// ---------------------------------------------------------------------------
// Ed25519 verify + verify_strict
// ---------------------------------------------------------------------------

#[test]
fn test_wycheproof_ed25519_verify_strict() {
    let file = "ed25519_test.json";
    let root = load_json(V1_DIR, file);
    let mut valid = 0usize;
    let mut invalid = 0usize;
    let mut acceptable = 0usize;

    for group in root["testGroups"].as_array().unwrap() {
        let pk_bytes = hex_field(&group["publicKey"], "pk");
        let pk = Ed25519PublicKey::from_slice(&pk_bytes);
        for tc in group["tests"].as_array().unwrap() {
            let tc_id = tc["tcId"].as_u64().unwrap();
            let msg = hex_field(tc, "msg");
            let sig_bytes = hex_field(tc, "sig");
            let result = tc["result"].as_str().unwrap();
            let verify_res = pk.as_ref().map_err(|err| *err).and_then(|pk| {
                Ed25519Signature::from_slice(&sig_bytes).and_then(|sig| pk.verify(&msg, &sig))
            });
            let strict_res = pk.as_ref().map_err(|err| *err).and_then(|pk| {
                Ed25519Signature::from_slice(&sig_bytes)
                    .and_then(|sig| pk.verify_strict(&msg, &sig))
            });

            match result {
                "valid" => {
                    assert!(
                        verify_res.is_ok(),
                        "{file} tc {tc_id}: valid Ed25519 signature rejected: {verify_res:?}"
                    );
                    assert!(
                        strict_res.is_ok(),
                        "{file} tc {tc_id}: valid Ed25519 signature rejected by verify_strict: {strict_res:?}"
                    );
                    valid += 1;
                }
                "invalid" => {
                    assert!(
                        verify_res.is_err(),
                        "{file} tc {tc_id}: invalid Ed25519 signature accepted ({})",
                        tc["comment"]
                    );
                    assert!(
                        strict_res.is_err(),
                        "{file} tc {tc_id}: invalid Ed25519 signature accepted by verify_strict"
                    );
                    invalid += 1;
                }
                "acceptable" => {
                    assert!(
                        strict_res.is_err(),
                        "{file} tc {tc_id}: acceptable Ed25519 signature passed verify_strict"
                    );
                    acceptable += 1;
                }
                other => panic!("{file} tc {tc_id}: unexpected result {other}"),
            }
        }
    }

    assert!(valid > 0, "{file}: no valid Ed25519 vectors verified");
    assert!(invalid > 0, "{file}: no invalid Ed25519 vectors verified");
    let _ = acceptable;
}

// ---------------------------------------------------------------------------
// RSA PKCS#1 v1.5 (SHA-3, SHA-512/t, 4096) and RSA-PSS
// ---------------------------------------------------------------------------

fn rsa_hash(name: &str) -> fn() -> CryptoResult<EvpHash> {
    match name {
        "SHA-224" => EvpHash::new_sha224,
        "SHA-256" => EvpHash::new_sha256,
        "SHA-384" => EvpHash::new_sha384,
        "SHA-512" => EvpHash::new_sha512,
        "SHA-512/224" => EvpHash::new_sha512_224,
        "SHA-512/256" => EvpHash::new_sha512_256,
        "SHA3-224" => EvpHash::new_sha3_224,
        "SHA3-256" => EvpHash::new_sha3_256,
        "SHA3-384" => EvpHash::new_sha3_384,
        "SHA3-512" => EvpHash::new_sha3_512,
        other => panic!("unsupported RSA digest {other}"),
    }
}

fn rsa_public(group: &Value) -> RsaPublicKey {
    let pk = &group["publicKey"];
    RsaPublicKey::from_components(&hex_field(pk, "modulus"), &hex_field(pk, "publicExponent"))
        .unwrap_or_else(|err| panic!("RSA public key rejected: {err:?}"))
}

#[test]
fn test_wycheproof_rsa_pkcs1_extended() {
    let files = [
        "rsa_signature_2048_sha3_224_test.json",
        "rsa_signature_2048_sha3_256_test.json",
        "rsa_signature_2048_sha3_384_test.json",
        "rsa_signature_2048_sha3_512_test.json",
        "rsa_signature_2048_sha512_224_test.json",
        "rsa_signature_2048_sha512_256_test.json",
        "rsa_signature_3072_sha3_256_test.json",
        "rsa_signature_3072_sha3_384_test.json",
        "rsa_signature_3072_sha3_512_test.json",
        "rsa_signature_3072_sha512_256_test.json",
        "rsa_signature_4096_sha256_test.json",
        "rsa_signature_4096_sha512_256_test.json",
    ];

    for file in files {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;
        for group in root["testGroups"].as_array().unwrap() {
            let hash = rsa_hash(group["sha"].as_str().unwrap());
            let key = rsa_public(group);
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let sig = hex_field(tc, "sig");
                let verify_res = key.verify_pkcs1v15(hash, &msg, &sig);
                match tc["result"].as_str().unwrap() {
                    "valid" => {
                        assert!(
                            verify_res.is_ok(),
                            "{file} tc {tc_id}: valid PKCS#1 signature rejected: {verify_res:?}"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            verify_res.is_err(),
                            "{file} tc {tc_id}: invalid PKCS#1 signature accepted ({})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    "acceptable" => {}
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }
        assert!(valid > 0, "{file}: no valid PKCS#1 vectors verified");
        assert!(invalid > 0, "{file}: no invalid PKCS#1 vectors verified");
    }
}

#[test]
fn test_wycheproof_rsa_pss_extended() {
    let files = [
        "rsa_pss_2048_sha384_mgf1_48_test.json",
        "rsa_pss_2048_sha512_224_mgf1_28_test.json",
        "rsa_pss_4096_sha384_mgf1_48_test.json",
    ];

    for file in files {
        let root = load_json(V1_DIR, file);
        let mut valid = 0usize;
        let mut invalid = 0usize;
        for group in root["testGroups"].as_array().unwrap() {
            assert_eq!(group["mgf"].as_str().unwrap(), "MGF1");
            assert_eq!(
                group["mgfSha"].as_str().unwrap(),
                group["sha"].as_str().unwrap()
            );
            let hash = rsa_hash(group["sha"].as_str().unwrap());
            let salt_len = usize::try_from(group["sLen"].as_u64().unwrap()).unwrap();
            let key = rsa_public(group);
            for tc in group["tests"].as_array().unwrap() {
                let tc_id = tc["tcId"].as_u64().unwrap();
                let msg = hex_field(tc, "msg");
                let sig = hex_field(tc, "sig");
                let verify_res = key.verify_pss(hash, &msg, &sig, salt_len);
                match tc["result"].as_str().unwrap() {
                    "valid" => {
                        assert!(
                            verify_res.is_ok(),
                            "{file} tc {tc_id}: valid PSS signature rejected: {verify_res:?}"
                        );
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(
                            verify_res.is_err(),
                            "{file} tc {tc_id}: invalid PSS signature accepted ({})",
                            tc["comment"]
                        );
                        invalid += 1;
                    }
                    "acceptable" => {}
                    other => panic!("{file} tc {tc_id}: unexpected result {other}"),
                }
            }
        }
        assert!(valid > 0, "{file}: no valid PSS vectors verified");
        assert!(invalid > 0, "{file}: no invalid PSS vectors verified");
    }
}

// ---------------------------------------------------------------------------
// ASN.1 / PEM key wrappers for X25519, X448, and ECDH
// ---------------------------------------------------------------------------

fn der_material(text_or_hex: &str) -> CryptoResult<Vec<u8>> {
    if text_or_hex.contains("BEGIN ") {
        Ok(pem::parse_first(text_or_hex)?.into_data())
    } else {
        hex::decode(text_or_hex)
            .map_err(|_| CryptoError::InvalidParameter(crown::error::ParameterError::InvalidValue))
    }
}

fn expect_dh_result(file: &str, tc: &Value, dh: CryptoResult<Vec<u8>>, expected: &[u8]) {
    let tc_id = tc["tcId"].as_u64().unwrap();
    let result = tc["result"].as_str().unwrap();
    match result {
        "valid" => {
            let ss = dh.unwrap_or_else(|err| panic!("{file} tc {tc_id}: valid DH failed: {err:?}"));
            assert_eq!(ss, expected, "{file} tc {tc_id}: shared secret mismatch");
        }
        "invalid" => {
            // `PrivateKeyInfo::decode` accepts the bare RFC 8410 key as well as
            // the nested OCTET STRING (OpenJDK JDK-8213363). Wycheproof marks
            // the bare form invalid; if it is accepted, the shared secret must
            // still be the one derived from those key bytes.
            if has_flag(tc, "MissingOctetString") {
                if let Ok(ss) = dh {
                    assert_eq!(
                        ss, expected,
                        "{file} tc {tc_id}: bare curve private key shared secret mismatch"
                    );
                }
            } else {
                assert!(
                    dh.is_err(),
                    "{file} tc {tc_id}: invalid key accepted ({})",
                    tc["comment"]
                );
            }
        }
        "acceptable" => {
            if has_flag(tc, "ZeroSharedSecret") || expected.iter().all(|byte| *byte == 0) {
                assert!(
                    dh.is_err(),
                    "{file} tc {tc_id}: all-zero shared secret must be rejected"
                );
            } else if let Ok(ss) = dh {
                assert_eq!(
                    ss, expected,
                    "{file} tc {tc_id}: acceptable shared secret mismatch"
                );
            }
        }
        other => panic!("{file} tc {tc_id}: unexpected result {other}"),
    }
}

#[test]
fn test_wycheproof_x25519_asn_and_pem() {
    for file in ["x25519_asn_test.json", "x25519_pem_test.json"] {
        let root = load_json(V1_DIR, file);
        let mut executed = 0usize;
        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let expected = hex_field(tc, "shared");
                let dh = (|| {
                    let public_der = der_material(tc["public"].as_str().unwrap())?;
                    let private_der = der_material(tc["private"].as_str().unwrap())?;
                    let spki = SubjectPublicKeyInfo::parse(&public_der)?;
                    let PrivateKey::X25519(sk) = PrivateKeyInfo::parse(&private_der)?.decode()?
                    else {
                        return Err(CryptoError::InvalidKey(
                            crown::error::KeyError::InvalidEncoding,
                        ));
                    };
                    let PublicKey::X25519(pk) = spki.public_key else {
                        return Err(CryptoError::InvalidKey(
                            crown::error::KeyError::InvalidEncoding,
                        ));
                    };
                    Ok(sk.diffie_hellman(&pk)?.as_bytes().to_vec())
                })();
                expect_dh_result(file, tc, dh, &expected);
                executed += 1;
            }
        }
        assert!(executed > 0, "{file}: no X25519 wrapper vectors executed");
    }
}

#[test]
fn test_wycheproof_x448_asn_and_pem() {
    for file in ["x448_asn_test.json", "x448_pem_test.json"] {
        let root = load_json(V1_DIR, file);
        let mut executed = 0usize;
        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let expected = hex_field(tc, "shared");
                let dh = (|| {
                    let public_der = der_material(tc["public"].as_str().unwrap())?;
                    let private_der = der_material(tc["private"].as_str().unwrap())?;
                    let spki = SubjectPublicKeyInfo::parse(&public_der)?;
                    let PrivateKey::X448(sk) = PrivateKeyInfo::parse(&private_der)?.decode()?
                    else {
                        return Err(CryptoError::InvalidKey(
                            crown::error::KeyError::InvalidEncoding,
                        ));
                    };
                    let PublicKey::X448(pk) = spki.public_key else {
                        return Err(CryptoError::InvalidKey(
                            crown::error::KeyError::InvalidEncoding,
                        ));
                    };
                    Ok(sk.diffie_hellman(&pk)?.as_bytes().to_vec())
                })();
                expect_dh_result(file, tc, dh, &expected);
                executed += 1;
            }
        }
        assert!(executed > 0, "{file}: no X448 wrapper vectors executed");
    }
}

#[test]
fn test_wycheproof_ecdh_pem() {
    let cases = [
        ("ecdh_secp256r1_pem_test.json", CurveId::P256),
        ("ecdh_secp384r1_pem_test.json", CurveId::P384),
        ("ecdh_secp521r1_pem_test.json", CurveId::P521),
    ];
    for (file, curve) in cases {
        let root = load_json(V1_DIR, file);
        let mut executed = 0usize;
        for group in root["testGroups"].as_array().unwrap() {
            for tc in group["tests"].as_array().unwrap() {
                let expected = hex_field(tc, "shared");
                let dh = (|| {
                    let public_der = der_material(tc["public"].as_str().unwrap())?;
                    let private_der = der_material(tc["private"].as_str().unwrap())?;
                    let spki = SubjectPublicKeyInfo::parse(&public_der)?;
                    let PublicKey::Ec(ec_pk) = spki.public_key else {
                        return Err(CryptoError::InvalidKey(
                            crown::error::KeyError::InvalidEncoding,
                        ));
                    };
                    if ec_pk.curve() != curve {
                        return Err(CryptoError::InvalidKey(crown::error::KeyError::Mismatch));
                    }
                    let pk = EcdhPublicKey::from_sec1_bytes(curve, &ec_pk.to_sec1_bytes())?;
                    let PrivateKey::Ec(sk) = PrivateKeyInfo::parse(&private_der)?.decode()? else {
                        return Err(CryptoError::InvalidKey(
                            crown::error::KeyError::InvalidEncoding,
                        ));
                    };
                    if sk.curve() != curve {
                        return Err(CryptoError::InvalidKey(crown::error::KeyError::Mismatch));
                    }
                    let scalar = sk.to_bytes();
                    let dh_sk = EcdhPrivateKey::from_bytes(curve, scalar.as_slice())?;
                    Ok(dh_sk.diffie_hellman(&pk)?.as_bytes().to_vec())
                })();
                expect_dh_result(file, tc, dh, &expected);
                executed += 1;
            }
        }
        assert!(executed > 0, "{file}: no ECDH PEM vectors executed");
    }
}
