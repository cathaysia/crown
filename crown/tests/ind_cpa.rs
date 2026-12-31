#![cfg(feature = "alloc")]
mod wycheproof;

use crown::hazmat::envelope::EvpBlockCipher;
use wycheproof::ind_cpa::*;

#[test]
fn test_ind_cpa() {
    let builder = |alg: &str, key: &[u8], iv: &[u8]| -> Option<EvpBlockCipher> {
        Some(
            match alg {
                "AES-CBC-PKCS5" => EvpBlockCipher::new_aes_cbc(key, iv),
                "ARIA-CBC-PKCS5" => EvpBlockCipher::new_aria_cbc(key, iv),
                _ => return None,
            }
            .unwrap(),
        )
    };

    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;

    for file in IND_CPA_TESTS {
        let test = get_ind_cpa_test(file);
        let algorithm = test.algorithm.unwrap();
        let mut file_valid = 0usize;
        let mut file_invalid = 0usize;

        for g in test.test_groups {
            for (idx, t) in g.tests.iter().enumerate() {
                let mut h = builder(
                    &algorithm,
                    &hex::decode(t.key.as_ref().unwrap()).unwrap(),
                    &hex::decode(t.iv.as_ref().unwrap()).unwrap(),
                )
                .unwrap();

                let is_valid = matches!(t.result.unwrap(), IndCpaTestVectorResult::Valid);
                if is_valid {
                    let mut out = hex::decode(t.msg.as_deref().unwrap()).unwrap();
                    h.encrypt_alloc(&mut out)
                        .unwrap_or_else(|_| panic!("{file} test {idx} encrypt failed."));

                    assert_eq!(
                        hex::encode(&out),
                        t.ct.as_deref().unwrap(),
                        "{file} test {idx} failed. expected: {:?}, got: {:?}, {}",
                        t.ct.as_deref().unwrap(),
                        hex::encode(&out),
                        t.comment.as_deref().unwrap_or("")
                    );

                    h.decrypt_alloc(&mut out).unwrap();
                    assert_eq!(&hex::encode(out), t.msg.as_deref().unwrap());
                    file_valid += 1;
                } else {
                    let mut ct_buf = hex::decode(t.ct.as_deref().unwrap()).unwrap();
                    assert!(
                        h.decrypt_alloc(&mut ct_buf).is_err(),
                        "{file} test {idx} (tcId {:?}, {:?}) unexpectedly accepted invalid ciphertext/padding",
                        t.tc_id,
                        t.comment.as_deref().unwrap_or("")
                    );
                    file_invalid += 1;
                }
            }
        }

        assert!(
            file_valid > 0,
            "{file}: no valid IND-CPA vectors were verified"
        );
        assert!(
            file_invalid > 0,
            "{file}: no invalid IND-CPA vectors were verified"
        );
        valid_checked += file_valid;
        invalid_checked += file_invalid;
    }

    assert!(valid_checked > 0, "no valid IND-CPA vectors verified");
    assert!(invalid_checked > 0, "no invalid IND-CPA vectors verified");
}

/// AES-XTS from wycheproof (`IndCpaTest` shape, the 64-bit `iv` is the data
/// unit tweak, little-endian inside the 128-bit tweak block).
#[test]
fn test_wycheproof_xts() {
    use crown::hazmat::block::aes::Aes;
    use crown::hazmat::modes::xts::Xts;

    let mut checked = 0usize;
    for file in XTS_TESTS {
        let test = get_ind_cpa_test(file);

        for g in test.test_groups {
            for (idx, t) in g.tests.iter().enumerate() {
                let key = hex::decode(t.key.as_ref().unwrap()).unwrap();
                let iv = hex::decode(t.iv.as_deref().unwrap_or_default()).unwrap();
                let msg = hex::decode(t.msg.as_deref().unwrap()).unwrap();
                let ct = hex::decode(t.ct.as_deref().unwrap()).unwrap();
                assert!(
                    iv.len() <= 16,
                    "{file} tc {idx}: unexpected tweak length {}",
                    iv.len()
                );

                let mut tweak = [0u8; 16];
                tweak[..iv.len()].copy_from_slice(&iv);

                // Half-key size 24 (AES-192) is explicitly unsupported by crown's XTS.
                if key.len() == 48 {
                    assert!(matches!(
                        Xts::<Aes>::new(&key),
                        Err(crown::error::CryptoError::InvalidKeySize { .. })
                    ));
                    continue;
                }
                let cipher = Xts::<Aes>::new(&key).unwrap_or_else(|e| {
                    panic!(
                        "{file} tc {idx}: Xts::new failed for key len {}: {e:?}",
                        key.len()
                    )
                });
                assert!(
                    matches!(t.result.unwrap(), IndCpaTestVectorResult::Valid),
                    "{file} tc {idx}: unexpected non-valid XTS vector"
                );
                let mut buf = msg.clone();
                cipher.encrypt(&tweak, &mut buf).unwrap();
                assert_eq!(hex::encode(&buf), hex::encode(&ct), "{file} tc {idx}");

                let mut dec = ct.clone();
                cipher.decrypt(&tweak, &mut dec).unwrap();
                assert_eq!(
                    hex::encode(&dec),
                    hex::encode(&msg),
                    "{file} tc {idx} decrypt"
                );
                checked += 1;
            }
        }
    }

    assert!(checked >= 82, "only {checked} XTS vectors were verified");

    // Explicit negative XTS cases: short plaintext (< 16 bytes) and identical key halves.
    let xts = Xts::<Aes>::new(
        &[0x11u8; 16]
            .into_iter()
            .chain([0x22u8; 16])
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut short = [0u8; 15];
    assert_eq!(
        xts.encrypt(&[0u8; 16], &mut short),
        Err(crown::error::CryptoError::InvalidLength)
    );
    assert_eq!(
        xts.decrypt(&[0u8; 16], &mut short),
        Err(crown::error::CryptoError::InvalidLength)
    );
    assert!(matches!(
        Xts::<Aes>::new(&[0x33u8; 32]),
        Err(crown::error::CryptoError::InvalidKey(_))
    ));
}
