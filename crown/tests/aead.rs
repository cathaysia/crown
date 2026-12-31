#![cfg(feature = "alloc")]
mod wycheproof;

use crown::aead::{Aead, AesGcm};
use crown::envelope::EvpAeadCipher;
use crown::error::CryptoError;
use crown::hazmat::envelope::EvpAeadHazmatExt;
#[cfg(feature = "legacy")]
use crown::legacy::envelope::EvpAeadLegacyExt;
use wycheproof::aead::*;

#[test]
fn test_aead() {
    let builder =
        |alg: &str, key: &[u8], nonce_len: usize, tag_len: usize| -> Option<EvpAeadCipher> {
            Some(
                match alg {
                    "CHACHA20-POLY1305" => EvpAeadCipher::new_chacha20_poly1305(key),
                    "XCHACHA20-POLY1305" => EvpAeadCipher::new_xchacha20_poly1305(key),
                    "AES-EAX" => return build_eax(key, nonce_len, tag_len),
                    "AES-CCM" => return build_ccm(CcmCipher::Aes, key, nonce_len, tag_len),
                    "ARIA-GCM" => EvpAeadCipher::new_aria_gcm(key),
                    "ARIA-CCM" => return build_ccm(CcmCipher::Aria, key, nonce_len, tag_len),
                    "CAMELLIA-CCM" => {
                        return build_ccm(CcmCipher::Camellia, key, nonce_len, tag_len);
                    }
                    "SM4-CCM" => return build_ccm(CcmCipher::Sm4, key, nonce_len, tag_len),
                    "SM4-GCM" => EvpAeadCipher::new_sm4_gcm(key),
                    #[cfg(feature = "legacy")]
                    "SEED-GCM" => EvpAeadCipher::new_kseed_gcm(key),
                    #[cfg(feature = "legacy")]
                    "SEED-CCM" => return build_ccm(CcmCipher::Kseed, key, nonce_len, tag_len),
                    _ => return None,
                }
                .unwrap(),
            )
        };

    let mut checked = 0usize;
    let mut zero_iv_rejected = 0usize;
    for file in AEAD_TESTS {
        let test = get_aead_test(file);
        let algorithm = test.algorithm.unwrap().replace("HKDF-", "");

        for g in test.test_groups {
            for (idx, t) in g.tests.iter().enumerate() {
                let key = hex::decode(t.key.as_ref().unwrap()).unwrap();
                let nonce = hex::decode(t.iv.as_ref().unwrap()).unwrap();
                let aad = hex::decode(t.aad.as_ref().unwrap()).unwrap();
                let expected_tag = hex::decode(t.tag.as_deref().unwrap()).unwrap();
                let msg = hex::decode(t.msg.as_deref().unwrap()).unwrap();
                let ct = hex::decode(t.ct.as_deref().unwrap()).unwrap();
                let result = t.result.unwrap();
                let comment = t.comment.as_deref().unwrap_or("");

                let case = AeadVector {
                    file,
                    algorithm: &algorithm,
                    idx,
                    result,
                    comment,
                    msg: &msg,
                    ct: &ct,
                    tag: &expected_tag,
                };
                if algorithm == "AES-GCM" {
                    match check_aes_gcm(&case, &key, &nonce, &aad) {
                        GcmOutcome::Valid => checked += 1,
                        GcmOutcome::ZeroIvRejected => zero_iv_rejected += 1,
                        GcmOutcome::Other => {}
                    }
                    continue;
                }

                let Some(h) = builder(&algorithm, &key, nonce.len(), expected_tag.len()) else {
                    // A parameter combination the envelope cannot express
                    // (for example an odd CCM tag): not verifiable here.
                    continue;
                };
                if nonce.len() != h.nonce_size() {
                    continue;
                }

                let sealed = seal_detached(&h, &msg, &nonce, &aad);
                if finish_aead(&case, sealed, |buf, tag| {
                    h.open_in_place_separate_tag(buf, tag, &nonce, &aad)
                }) {
                    checked += 1;
                }
            }
        }
    }

    assert!(checked > 1000, "only {checked} AEAD vectors were verified");
    assert!(
        zero_iv_rejected > 0,
        "no zero-length AES-GCM IVs were rejected"
    );
}

struct AeadVector<'a> {
    file: &'a str,
    algorithm: &'a str,
    idx: usize,
    result: AeadTestVectorResult,
    comment: &'a str,
    msg: &'a [u8],
    ct: &'a [u8],
    tag: &'a [u8],
}

enum GcmOutcome {
    Valid,
    ZeroIvRejected,
    Other,
}

fn seal_detached(
    cipher: &EvpAeadCipher,
    msg: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let mut out = msg.to_vec();
    let tag = cipher.seal_in_place_separate_tag(&mut out, nonce, aad)?;
    Ok((out, tag))
}

fn check_aes_gcm(case: &AeadVector<'_>, key: &[u8], nonce: &[u8], aad: &[u8]) -> GcmOutcome {
    if case.tag.len() != 16 {
        panic!(
            "{} tc {}: unexpected AES-GCM tag length {}",
            case.file,
            case.idx,
            case.tag.len()
        );
    }
    if nonce.is_empty() {
        let err = AesGcm::<0, 16>::from_key(key).expect_err("zero-length GCM nonce must fail");
        assert!(
            matches!(err, CryptoError::InvalidNonceSize { actual: 0, .. }),
            "{} tc {}: zero-length IV returned {err:?}",
            case.file,
            case.idx
        );
        assert!(
            matches!(case.result, AeadTestVectorResult::Invalid),
            "{} tc {}: zero-length IV is not marked invalid",
            case.file,
            case.idx
        );
        return GcmOutcome::ZeroIvRejected;
    }

    macro_rules! run {
        ($n:literal) => {{
            let cipher = AesGcm::<$n, 16>::from_key(key).unwrap_or_else(|err| {
                panic!(
                    "{} tc {}: AesGcm::<{}, 16> rejected the key: {err:?}",
                    case.file, case.idx, $n
                )
            });
            let sealed = (|| {
                let mut out = case.msg.to_vec();
                let tag = cipher.seal_in_place_separate_tag(&mut out, nonce, aad)?;
                Ok((out, tag.to_vec()))
            })();
            finish_aead(case, sealed, |buf, tag| {
                cipher.open_in_place_separate_tag(buf, tag, nonce, aad)
            })
        }};
    }

    let valid = match nonce.len() {
        1 => run!(1),
        2 => run!(2),
        4 => run!(4),
        6 => run!(6),
        8 => run!(8),
        10 => run!(10),
        12 => run!(12),
        15 => run!(15),
        16 => run!(16),
        20 => run!(20),
        32 => run!(32),
        64 => run!(64),
        128 => run!(128),
        257 => run!(257),
        other => panic!(
            "{} tc {}: unhandled AES-GCM IV length {other}",
            case.file, case.idx
        ),
    };
    if valid {
        GcmOutcome::Valid
    } else {
        GcmOutcome::Other
    }
}

fn build_eax(key: &[u8], nonce_len: usize, tag_len: usize) -> Option<EvpAeadCipher> {
    macro_rules! build_tag {
        ($tag:literal) => {
            EvpAeadCipher::new_aes_eax::<$tag>(key, nonce_len).ok()
        };
    }
    match tag_len {
        1 => build_tag!(1),
        2 => build_tag!(2),
        3 => build_tag!(3),
        4 => build_tag!(4),
        5 => build_tag!(5),
        6 => build_tag!(6),
        7 => build_tag!(7),
        8 => build_tag!(8),
        9 => build_tag!(9),
        10 => build_tag!(10),
        11 => build_tag!(11),
        12 => build_tag!(12),
        13 => build_tag!(13),
        14 => build_tag!(14),
        15 => build_tag!(15),
        16 => build_tag!(16),
        _ => None,
    }
}

fn finish_aead(
    case: &AeadVector<'_>,
    sealed: Result<(Vec<u8>, Vec<u8>), CryptoError>,
    mut open: impl FnMut(&mut [u8], &[u8]) -> Result<(), CryptoError>,
) -> bool {
    let AeadVector {
        file,
        algorithm,
        idx,
        result,
        comment,
        msg,
        ct,
        tag: expected_tag,
    } = case;
    match result {
        AeadTestVectorResult::Valid => {
            let (out, tag) = sealed.unwrap_or_else(|err| {
                panic!("{file}: {algorithm} test {idx} failed to seal: {err:?}")
            });
            assert_eq!(
                out, *ct,
                "{file}: {algorithm} test {idx} ciphertext mismatch ({comment})"
            );
            assert_eq!(
                tag, *expected_tag,
                "{file}: {algorithm} test {idx} tag mismatch ({comment})"
            );
            let mut opened = out;
            open(&mut opened, &tag).unwrap_or_else(|err| {
                panic!("{file}: {algorithm} test {idx} failed to open: {err:?}")
            });
            assert_eq!(opened, *msg, "{file}: {algorithm} test {idx} roundtrip");
            true
        }
        AeadTestVectorResult::Invalid => {
            let mut invalid_ct = ct.to_vec();
            assert!(
                open(&mut invalid_ct, expected_tag).is_err(),
                "{file}: {algorithm} test {idx} accepted an invalid vector ({comment})"
            );
            if let Ok((_, tag)) = sealed {
                assert_ne!(
                    tag, *expected_tag,
                    "{file}: {algorithm} test {idx} reproduced a tag marked invalid"
                );
            }
            false
        }
        AeadTestVectorResult::Acceptable => {
            if let Ok((out, tag)) = sealed {
                assert_eq!(
                    out, *ct,
                    "{file}: {algorithm} test {idx} acceptable ciphertext mismatch ({comment})"
                );
                assert_eq!(
                    tag, *expected_tag,
                    "{file}: {algorithm} test {idx} acceptable tag mismatch ({comment})"
                );
                let mut opened = out;
                open(&mut opened, &tag).unwrap_or_else(|err| {
                    panic!("{file}: {algorithm} test {idx} acceptable open failed: {err:?}")
                });
                assert_eq!(opened, *msg);
            }
            false
        }
    }
}

enum CcmCipher {
    Aes,
    Aria,
    Camellia,
    Sm4,
    #[cfg(feature = "legacy")]
    Kseed,
}

fn build_ccm(
    cipher: CcmCipher,
    key: &[u8],
    nonce_len: usize,
    tag_len: usize,
) -> Option<EvpAeadCipher> {
    macro_rules! build_with_nonce {
        ($tag_size:literal) => {
            match nonce_len {
                7 => build_ccm_with_params::<$tag_size, 7>(&cipher, key),
                8 => build_ccm_with_params::<$tag_size, 8>(&cipher, key),
                9 => build_ccm_with_params::<$tag_size, 9>(&cipher, key),
                10 => build_ccm_with_params::<$tag_size, 10>(&cipher, key),
                11 => build_ccm_with_params::<$tag_size, 11>(&cipher, key),
                12 => build_ccm_with_params::<$tag_size, 12>(&cipher, key),
                13 => build_ccm_with_params::<$tag_size, 13>(&cipher, key),
                _ => return None,
            }
        };
    }

    Some(
        match tag_len {
            4 => build_with_nonce!(4),
            6 => build_with_nonce!(6),
            8 => build_with_nonce!(8),
            10 => build_with_nonce!(10),
            12 => build_with_nonce!(12),
            14 => build_with_nonce!(14),
            16 => build_with_nonce!(16),
            _ => return None,
        }
        .unwrap(),
    )
}

fn build_ccm_with_params<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
    cipher: &CcmCipher,
    key: &[u8],
) -> crown::error::CryptoResult<EvpAeadCipher> {
    match cipher {
        CcmCipher::Aes => EvpAeadCipher::new_aes_ccm::<TAG_SIZE, NONCE_SIZE>(key),
        CcmCipher::Aria => EvpAeadCipher::new_aria_ccm::<TAG_SIZE, NONCE_SIZE>(key),
        CcmCipher::Camellia => EvpAeadCipher::new_camellia_ccm::<TAG_SIZE, NONCE_SIZE>(key, None),
        CcmCipher::Sm4 => EvpAeadCipher::new_sm4_ccm::<TAG_SIZE, NONCE_SIZE>(key),
        #[cfg(feature = "legacy")]
        CcmCipher::Kseed => EvpAeadCipher::new_kseed_ccm::<TAG_SIZE, NONCE_SIZE>(key),
    }
}

/// AES-SIV from wycheproof: the `DaeadTest` groups carry `ct` as the tag
/// followed by the ciphertext, the AEAD-shaped ones keep the tag separate and
/// use the nonce as the final AAD element.
#[test]
fn test_wycheproof_siv() {
    use crown::aead::siv::AesSiv;

    let mut checked = 0usize;
    let mut rejected = 0usize;
    for file in SIV_TESTS {
        let test = get_aead_test(file);

        for g in test.test_groups {
            for (idx, t) in g.tests.iter().enumerate() {
                let key = hex::decode(t.key.as_ref().unwrap()).unwrap();
                let aad = hex::decode(t.aad.as_deref().unwrap_or_default()).unwrap();
                let msg = hex::decode(t.msg.as_deref().unwrap()).unwrap();
                let ct = hex::decode(t.ct.as_deref().unwrap()).unwrap();

                // The nonce, when present, is the last AAD element.
                let nonce = t.iv.as_deref().map(|iv| hex::decode(iv).unwrap());
                let mut aads: Vec<&[u8]> = vec![&aad];
                if let Some(nonce) = &nonce {
                    aads.push(nonce);
                }

                let Ok(siv) = AesSiv::new(&key) else {
                    // Unsupported key size for this vector.
                    continue;
                };
                let tag = t.tag.as_deref().map(|tag| hex::decode(tag).unwrap());

                // `(expected tag, expected ciphertext)`, the tag being the
                // prefix of `ct` in the DAEAD shape.
                let (expected_tag, expected_ct) = match &tag {
                    Some(tag) => (tag.clone(), ct.clone()),
                    None => (ct[..16].to_vec(), ct[16..].to_vec()),
                };

                let mut buf = msg.clone();
                let computed_tag = siv.seal_in_place(&mut buf, &aads).unwrap();

                match t.result {
                    Some(AeadTestVectorResult::Valid) => {
                        assert_eq!(
                            hex::encode(computed_tag),
                            hex::encode(&expected_tag),
                            "{file} tc {idx} tag"
                        );
                        assert_eq!(
                            hex::encode(&buf),
                            hex::encode(&expected_ct),
                            "{file} tc {idx} ct"
                        );

                        let mut buf = expected_ct.clone();
                        siv.open_in_place(&mut buf, &expected_tag, &aads).unwrap();
                        assert_eq!(hex::encode(&buf), hex::encode(&msg), "{file} tc {idx} open");
                        checked += 1;
                    }
                    Some(AeadTestVectorResult::Invalid) => {
                        let mut buf = expected_ct.clone();
                        assert!(
                            siv.open_in_place(&mut buf, &expected_tag, &aads).is_err(),
                            "{file}: invalid SIV vector accepted (tc {idx})"
                        );
                        rejected += 1;
                    }
                    Some(AeadTestVectorResult::Acceptable) | None => {}
                }
            }
        }
    }

    assert!(checked > 100, "only {checked} SIV vectors were verified");
    assert!(
        rejected > 10,
        "only {rejected} negative SIV vectors were rejected"
    );
}
