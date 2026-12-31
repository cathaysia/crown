#![cfg(feature = "alloc")]
//! Golden vectors for the MAC family from the vendored wycheproof and
//! pyca/cryptography trees: CMAC, GMAC, KMAC, SipHash, Poly1305 and the HMAC
//! variants that have no wycheproof v0 file.

mod utils;
mod wycheproof;

use crown::core::Update;
use crown::envelope::EvpMac;
use crown::error::CryptoError;
use crown::hash::HashUser;
use crown::hazmat::block::aes::Aes;
use crown::hazmat::block::BlockCipher;
use crown::hazmat::envelope::EvpMacHazmatExt;
use crown::hazmat::mac::{gmac::Gmac, siphash};
use crown::mac::cmac::Cmac as CmacMac;
use crown::mac::{cmac::Cmac, kmac::Kmac128, kmac::Kmac256, Mac};
use utils::{parse_vectors, read_pyca};
use wycheproof::mac::with_iv::MacWithIvTestVectorResult;
use wycheproof::mac::*;

fn hex_to_bytes(s: &Option<String>) -> Vec<u8> {
    hex::decode(s.as_deref().unwrap_or_default()).unwrap()
}

type CmacVerifyOutcome = (Vec<u8>, Option<Result<(), CryptoError>>);

/// CMAC over a 128-bit block cipher; `None` when the key is rejected.
/// When `verify_full` is set, also exercises `Mac::verify` against `expected`.
fn cmac_tag_and_verify<C: BlockCipher>(
    make_cipher: impl Fn() -> Result<C, CryptoError>,
    msg: &[u8],
    expected: &[u8],
    verify_full: bool,
) -> Option<CmacVerifyOutcome> {
    let mut mac = Cmac::<C, 16>::new(make_cipher().ok()?).ok()?;
    mac.update(msg);
    let tag = mac.finalize().to_vec();

    let verified = if verify_full {
        let mut verifier = Cmac::<C, 16>::new(make_cipher().ok()?).ok()?;
        verifier.update(msg);
        Some(verifier.verify(expected))
    } else {
        None
    };

    Some((tag, verified))
}

#[test]
fn test_wycheproof_cmac() {
    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;

    for file in CMAC_TESTS {
        let test = get_mac_test(file);
        let algorithm = test.algorithm.unwrap_or_default();

        for group in test.test_groups {
            let tag_size = group.tag_size.unwrap_or(128) as usize / 8;

            for t in group.tests {
                let key = hex_to_bytes(&t.key);
                let msg = hex_to_bytes(&t.msg);
                let expected = hex_to_bytes(&t.tag);
                let verify_full = tag_size == 16;

                // The AES/ARIA/Camellia key schedule rejects the short and
                // oversized keys of the negative cases, which is itself the
                // required behaviour.
                let result = match algorithm.as_str() {
                    "AES-CMAC" => {
                        cmac_tag_and_verify(|| Aes::new(&key), &msg, &expected, verify_full)
                    }
                    "ARIA-CMAC" => cmac_tag_and_verify(
                        || crown::hazmat::block::aria::Aria::new(&key),
                        &msg,
                        &expected,
                        verify_full,
                    ),
                    "CAMELLIA-CMAC" => cmac_tag_and_verify(
                        || crown::hazmat::block::camellia::Camellia::new(&key, None),
                        &msg,
                        &expected,
                        verify_full,
                    ),
                    other => panic!("unexpected algorithm {other}"),
                };

                let Some((tag, verified)) = result else {
                    assert!(
                        matches!(t.result, Some(MacTestVectorResult::Invalid)),
                        "{file}: {algorithm} rejected key {} on non-invalid tc {}",
                        hex::encode(&key),
                        t.tc_id.unwrap_or_default()
                    );
                    continue;
                };
                let computed = &tag[..tag_size];

                match t.result {
                    Some(MacTestVectorResult::Valid) => {
                        assert_eq!(
                            hex::encode(computed),
                            hex::encode(&expected),
                            "{file}: {algorithm} tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        if let Some(v) = verified {
                            assert_eq!(
                                v,
                                Ok(()),
                                "{file}: {algorithm} verify tc {}",
                                t.tc_id.unwrap_or_default()
                            );
                        }
                        valid_checked += 1;
                    }
                    Some(MacTestVectorResult::Invalid) => {
                        assert_ne!(
                            hex::encode(computed),
                            hex::encode(&expected),
                            "{file}: {algorithm} accepted a bad tag (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                        if let Some(v) = verified {
                            assert_eq!(
                                v,
                                Err(CryptoError::AuthenticationFailed),
                                "{file}: {algorithm} verify accepted a bad tag (tc {})",
                                t.tc_id.unwrap_or_default()
                            );
                        }
                        invalid_checked += 1;
                    }
                    Some(MacTestVectorResult::Acceptable) | None => {}
                }
            }
        }
    }

    assert!(valid_checked > 0, "no valid CMAC vectors were verified");
    assert!(invalid_checked > 0, "no invalid CMAC vectors were verified");
    assert!(
        valid_checked + invalid_checked > 500,
        "only {} CMAC vectors were verified",
        valid_checked + invalid_checked
    );
}

#[test]
fn test_wycheproof_gmac() {
    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;

    for file in GMAC_TESTS {
        let test = get_mac_with_iv_test(file);

        for group in test.test_groups {
            // GMAC here is the 96-bit IV / 128-bit tag form. Other sizes are
            // rejected by `EvpMac::new_gmac_aes` instead of being skipped.
            if group.iv_size != Some(96) || group.tag_size.unwrap_or(128) != 128 {
                for t in group.tests {
                    let key = hex_to_bytes(&t.key);
                    let iv = hex_to_bytes(&t.iv);
                    let err = EvpMac::new_gmac_aes(&key, &iv).err();
                    if iv.len() != 12 {
                        assert!(
                            matches!(err, Some(CryptoError::InvalidIvSize(_))),
                            "{file}: GMAC iv len {} must be rejected, got {err:?}",
                            iv.len()
                        );
                    } else {
                        assert!(
                            err.is_some(),
                            "{file}: unsupported GMAC parameters were accepted (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                    }
                    invalid_checked += 1;
                }
                continue;
            }

            for t in group.tests {
                let key = hex_to_bytes(&t.key);
                let iv: [u8; 12] = hex_to_bytes(&t.iv).try_into().unwrap();
                let msg = hex_to_bytes(&t.msg);
                let expected = hex_to_bytes(&t.tag);

                let Ok(cipher) = Aes::new(&key) else {
                    assert!(matches!(t.result, Some(MacWithIvTestVectorResult::Invalid)));
                    continue;
                };
                let mut mac = Gmac::new(cipher.clone(), &iv).unwrap();
                mac.update(&msg);
                let tag = mac.finalize();

                let mut verifier = Gmac::new(cipher, &iv).unwrap();
                verifier.update(&msg);
                let verified = verifier.verify(&expected);

                match t.result {
                    Some(MacWithIvTestVectorResult::Valid) => {
                        assert_eq!(
                            hex::encode(tag),
                            hex::encode(&expected),
                            "{file}: GMAC tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        assert_eq!(
                            verified,
                            Ok(()),
                            "{file}: GMAC verify tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        valid_checked += 1;
                    }
                    Some(MacWithIvTestVectorResult::Invalid) => {
                        assert_ne!(
                            hex::encode(tag),
                            hex::encode(&expected),
                            "{file}: GMAC accepted a bad tag (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                        assert_eq!(
                            verified,
                            Err(CryptoError::AuthenticationFailed),
                            "{file}: GMAC verify accepted a bad tag (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                        invalid_checked += 1;
                    }
                    Some(MacWithIvTestVectorResult::Acceptable) | None => {}
                }
            }
        }
    }

    assert!(valid_checked > 0, "no valid GMAC vectors were verified");
    assert!(invalid_checked > 0, "no invalid GMAC vectors were verified");
    assert!(
        valid_checked + invalid_checked > 200,
        "only {} GMAC vectors were verified",
        valid_checked + invalid_checked
    );
}

#[test]
fn test_wycheproof_kmac() {
    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;

    for file in KMAC_TESTS {
        let test = get_mac_test(file);
        let algorithm = test.algorithm.unwrap_or_default();

        for group in test.test_groups {
            let tag_size = group.tag_size.unwrap_or(256) as usize / 8;

            for t in group.tests {
                let key = hex_to_bytes(&t.key);
                let msg = hex_to_bytes(&t.msg);
                let expected = hex_to_bytes(&t.tag);

                let (out, verified) = match algorithm.as_str() {
                    "KMAC128" => {
                        let mut mac = Kmac128::new(&key, b"")
                            .unwrap_or_else(|_| panic!("{file}: {algorithm} key rejected"));
                        mac.update(&msg);
                        let out = mac.finalize_vec(tag_size);

                        let mut verifier = Kmac128::new(&key, b"")
                            .unwrap_or_else(|_| panic!("{file}: {algorithm} key rejected"));
                        verifier.update(&msg);
                        (out, verifier.verify(&expected))
                    }
                    "KMAC256" => {
                        let mut mac = Kmac256::new(&key, b"")
                            .unwrap_or_else(|_| panic!("{file}: {algorithm} key rejected"));
                        mac.update(&msg);
                        let out = mac.finalize_vec(tag_size);

                        let mut verifier = Kmac256::new(&key, b"")
                            .unwrap_or_else(|_| panic!("{file}: {algorithm} key rejected"));
                        verifier.update(&msg);
                        (out, verifier.verify(&expected))
                    }
                    other => panic!("unexpected algorithm {other}"),
                };

                match t.result {
                    Some(MacTestVectorResult::Valid) => {
                        assert_eq!(
                            hex::encode(&out),
                            hex::encode(&expected),
                            "{file}: {algorithm} tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        assert_eq!(
                            verified,
                            Ok(()),
                            "{file}: {algorithm} verify tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        valid_checked += 1;
                    }
                    Some(MacTestVectorResult::Invalid) => {
                        assert_ne!(
                            hex::encode(&out),
                            hex::encode(&expected),
                            "{file}: {algorithm} accepted a bad tag (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                        assert_eq!(
                            verified,
                            Err(CryptoError::AuthenticationFailed),
                            "{file}: {algorithm} verify accepted a bad tag (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                        invalid_checked += 1;
                    }
                    Some(MacTestVectorResult::Acceptable) | None => {}
                }
            }
        }
    }

    assert!(valid_checked > 0, "no valid KMAC vectors were verified");
    assert!(invalid_checked > 0, "no invalid KMAC vectors were verified");
    assert!(
        valid_checked + invalid_checked > 100,
        "only {} KMAC vectors were verified",
        valid_checked + invalid_checked
    );
}

#[test]
fn test_wycheproof_siphash() {
    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;
    let mut tampered_rejected = 0usize;

    for file in SIPHASH_TESTS {
        let test = get_mac_test(file);
        let algorithm = test.algorithm.unwrap_or_default();

        for group in test.test_groups {
            let tag_size = group.tag_size.unwrap_or(64) as usize / 8;

            for t in group.tests {
                let key: [u8; 16] = hex_to_bytes(&t.key).try_into().unwrap();
                let msg = hex_to_bytes(&t.msg);
                let expected = hex_to_bytes(&t.tag);
                let mut tampered = expected.clone();
                tampered[0] ^= 0x01;

                let (tag, verified, tampered_verified) = match (algorithm.as_str(), tag_size) {
                    ("SipHash-2-4", 8) => {
                        let mut verifier = siphash::SipHash::new(&key, siphash::TAG_SIZE).unwrap();
                        verifier.update(&msg);
                        let mut bad = siphash::SipHash::new(&key, siphash::TAG_SIZE).unwrap();
                        bad.update(&msg);
                        (
                            siphash::sum(&msg, &key).to_vec(),
                            verifier.verify(&expected),
                            bad.verify(&tampered),
                        )
                    }
                    ("SipHashX-2-4", 16) => {
                        let mut verifier =
                            siphash::SipHash::new(&key, siphash::TAG_SIZE_128).unwrap();
                        verifier.update(&msg);
                        let mut bad = siphash::SipHash::new(&key, siphash::TAG_SIZE_128).unwrap();
                        bad.update(&msg);
                        (
                            siphash::sum128(&msg, &key).to_vec(),
                            verifier.verify(&expected),
                            bad.verify(&tampered),
                        )
                    }
                    (alg, size) => panic!("unexpected {alg} with a {size}-byte tag"),
                };

                match t.result {
                    Some(MacTestVectorResult::Valid) => {
                        assert_eq!(
                            hex::encode(&tag),
                            hex::encode(&expected),
                            "{file}: {algorithm} tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        assert_eq!(
                            verified,
                            Ok(()),
                            "{file}: {algorithm} verify tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        assert_eq!(
                            tampered_verified,
                            Err(CryptoError::AuthenticationFailed),
                            "{file}: {algorithm} verify accepted tampered tag tc {}",
                            t.tc_id.unwrap_or_default()
                        );
                        valid_checked += 1;
                        tampered_rejected += 1;
                    }
                    Some(MacTestVectorResult::Invalid) => {
                        assert_ne!(
                            hex::encode(&tag),
                            hex::encode(&expected),
                            "{file}: {algorithm} accepted a bad tag (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                        assert_eq!(
                            verified,
                            Err(CryptoError::AuthenticationFailed),
                            "{file}: {algorithm} verify accepted a bad tag (tc {})",
                            t.tc_id.unwrap_or_default()
                        );
                        invalid_checked += 1;
                    }
                    Some(MacTestVectorResult::Acceptable) | None => {}
                }
            }
        }
    }

    assert!(
        valid_checked >= 80,
        "only {valid_checked} SipHash vectors were verified"
    );
    assert_eq!(tampered_rejected, valid_checked);
    let _ = invalid_checked;
}

/// HMAC variants that only exist as wycheproof v1 files.
#[test]
fn test_wycheproof_hmac_extra() {
    use crown::envelope::EvpHash;
    use crown::mac::hmac;

    let mut checked = 0usize;

    for file in HMAC_EXTRA_TESTS {
        let test = get_mac_test(file);
        let algorithm = test.algorithm.unwrap_or_default().replace("HMAC", "");

        for group in test.test_groups {
            let tag_size = group.tag_size.unwrap_or(0) as usize / 8;

            for t in group.tests {
                let key = hex_to_bytes(&t.key);
                let msg = hex_to_bytes(&t.msg);
                let expected = hex_to_bytes(&t.tag);

                let mut h = match algorithm.as_str() {
                    "SHA512/224" => EvpHash::new_sha512_224_hmac(&key),
                    "SHA512/256" => EvpHash::new_sha512_256_hmac(&key),
                    "SM3" => EvpHash::new_sm3_hmac(&key),
                    other => panic!("unexpected algorithm {other}"),
                }
                .unwrap();
                if tag_size != h.size() {
                    continue;
                }
                h.update(&msg);
                let tag = h.sum();

                match t.result {
                    Some(MacTestVectorResult::Valid) => {
                        assert!(hmac::equal(&tag, &expected), "{file}: {algorithm}");
                        checked += 1;
                    }
                    Some(MacTestVectorResult::Invalid) => {
                        assert!(!hmac::equal(&tag, &expected), "{file}: {algorithm}");
                        checked += 1;
                    }
                    Some(MacTestVectorResult::Acceptable) | None => {}
                }
            }
        }
    }

    assert!(checked > 200, "only {checked} HMAC vectors were verified");
}

#[test]
fn test_pyca_cmac() {
    let mut checked = 0usize;

    let files: &[(&str, bool)] = &[
        ("CMAC/nist-800-38b-aes128.txt", false),
        ("CMAC/nist-800-38b-aes192.txt", false),
        ("CMAC/nist-800-38b-aes256.txt", false),
        #[cfg(feature = "legacy")]
        ("CMAC/nist-800-38b-3des.txt", true),
    ];

    for &(file, tripledes) in files {
        for v in parse_vectors(&read_pyca(file)) {
            let Some(key) = v
                .concat(&["key"])
                .or_else(|| v.concat(&["key1", "key2", "key3"]))
            else {
                continue;
            };
            let (Some(message), Some(output)) = (v.field(&["message"]), v.field(&["output"]))
            else {
                continue;
            };

            let tag = if tripledes {
                #[cfg(feature = "legacy")]
                {
                    let cipher = crown::legacy::block::des::TripleDes::new(&key).unwrap();
                    let mut mac = CmacMac::<_, 8>::new(cipher).unwrap();
                    mac.update(message);
                    mac.finalize().to_vec()
                }
                #[cfg(not(feature = "legacy"))]
                unreachable!()
            } else {
                let cipher = Aes::new(&key).unwrap();
                let mut mac = CmacMac::<_, 16>::new(cipher).unwrap();
                mac.update(message);
                mac.finalize().to_vec()
            };

            assert_eq!(
                hex::encode(&tag),
                hex::encode(output),
                "{file}: CMAC key {}",
                hex::encode(&key)
            );
            checked += 1;
        }
    }

    let min_expected = if cfg!(feature = "legacy") { 16 } else { 12 };
    assert!(
        checked >= min_expected,
        "only {checked} CMAC vectors were verified"
    );
}

#[test]
fn test_pyca_poly1305() {
    use crown::hazmat::mac::poly1305;

    let mut checked = 0usize;
    for v in parse_vectors(&read_pyca("poly1305/rfc7539.txt")) {
        let (Some(key), Some(msg), Some(tag)) =
            (v.field(&["key"]), v.field(&["msg"]), v.field(&["tag"]))
        else {
            continue;
        };
        let key: [u8; 32] = key.try_into().unwrap();

        assert_eq!(
            hex::encode(poly1305::sum(msg, &key)),
            hex::encode(tag),
            "poly1305: key {} msg {}",
            hex::encode(key),
            hex::encode(msg)
        );
        assert!(poly1305::verify(&tag.try_into().unwrap(), msg, &key));
        checked += 1;
    }

    assert!(
        checked > 10,
        "only {checked} Poly1305 vectors were verified"
    );
}

#[test]
fn test_evp_mac_siphash_output_len() {
    let key = [0x42u8; 16];
    let msg = b"fuzz regression: the envelope tag must honor output_len";

    let mut short = EvpMac::new_siphash(&key, 8).unwrap();
    short.update(msg);
    assert_eq!(short.finalize(), siphash::sum(msg, &key).to_vec());

    let mut long = EvpMac::new_siphash(&key, 16).unwrap();
    long.update(msg);
    assert_eq!(long.finalize(), siphash::sum128(msg, &key).to_vec());
}
