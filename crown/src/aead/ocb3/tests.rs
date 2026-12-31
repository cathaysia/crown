use crate::{
    aead::{
        ocb3::{AesOcb3, Ocb3, Ocb3Cipher},
        Aead, AeadUser,
    },
    block::{aes::Aes, sm4::Sm4},
    envelope::EvpAeadCipher,
    error::CryptoError,
    hazmat::envelope::EvpAeadHazmatExt,
};
use hex;

#[test]
fn named_aes_ocb3_and_ocb3_cipher_constructors() {
    let key = [0x11u8; 16];
    let nonce = [0x22u8; 12];
    let mut buf = *b"direct AesOcb3::new roundtrip!";
    let expected = buf;

    let cipher = AesOcb3::new(&key).unwrap();
    let tag = cipher
        .seal_in_place_separate_tag(&mut buf, &nonce, b"aad")
        .unwrap();
    assert_ne!(buf, expected);
    assert_ne!(tag, [0u8; 16]);
    let mut ref_buf = expected;
    let ref_tag = Aes::new(&key)
        .unwrap()
        .to_ocb3::<16, 12>()
        .unwrap()
        .seal_in_place_separate_tag(&mut ref_buf, &nonce, b"aad")
        .unwrap();
    assert_eq!(buf, ref_buf);
    assert_eq!(tag, ref_tag);
    cipher
        .open_in_place_separate_tag(&mut buf, &tag, &nonce, b"aad")
        .unwrap();
    assert_eq!(buf, expected);

    let sm4_ocb3 = Ocb3Cipher::<16, 12, _>::new(Sm4::new(&key).unwrap()).unwrap();
    let tag2 = sm4_ocb3
        .seal_in_place_separate_tag(&mut buf, &nonce, b"aad")
        .unwrap();
    assert_ne!(buf, expected);
    assert_ne!(tag2, [0u8; 16]);
    let mut ref_sm4_buf = expected;
    let ref_sm4_tag = Sm4::new(&key)
        .unwrap()
        .to_ocb3::<16, 12>()
        .unwrap()
        .seal_in_place_separate_tag(&mut ref_sm4_buf, &nonce, b"aad")
        .unwrap();
    assert_eq!(buf, ref_sm4_buf);
    assert_eq!(tag2, ref_sm4_tag);
    sm4_ocb3
        .open_in_place_separate_tag(&mut buf, &tag2, &nonce, b"aad")
        .unwrap();
    assert_eq!(buf, expected);

    // Invalid tag/nonce parameters return errors instead of panicking.
    assert!(matches!(
        AesOcb3::<0, 12>::from_key(&key).err(),
        Some(CryptoError::InvalidTagSize { actual: 0, .. })
    ));
    assert!(matches!(
        AesOcb3::<16, 0>::from_key(&key).err(),
        Some(CryptoError::InvalidNonceSize { actual: 0, .. })
    ));
}

#[test]
fn aes_ocb3_rejects_wrong_aad_tampered_ciphertext_and_wrong_tag_len() {
    let key = [0x44u8; 16];
    let nonce = [0x55u8; 12];
    let aad = b"ocb3-aad";
    let plaintext = *b"multi-block ocb3 payload with a tail!";

    let cipher = AesOcb3::new(&key).unwrap();
    let mut sealed = plaintext;
    let tag = cipher
        .seal_in_place_separate_tag(&mut sealed, &nonce, aad)
        .unwrap();
    assert_ne!(sealed, plaintext);
    assert_ne!(tag, [0u8; 16]);

    // Wrong AAD fails authentication and zero-wipes buffer.
    let mut attempt = sealed;
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut attempt, &tag, &nonce, b"wrong-aad"),
        Err(CryptoError::AuthenticationFailed)
    );
    assert!(attempt.iter().all(|&b| b == 0));

    // Tampered ciphertext (both full-block and tail bytes) fails and zero-wipes buffer.
    for idx in [0usize, plaintext.len() - 1] {
        let mut attempt = sealed;
        attempt[idx] ^= 0x01;
        assert_eq!(
            cipher.open_in_place_separate_tag(&mut attempt, &tag, &nonce, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(attempt.iter().all(|&b| b == 0));
    }

    // Short and overlong tags return InvalidTagSize without modifying the buffer.
    let mut untouched = sealed;
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut untouched, &tag[..15], &nonce, aad),
        Err(CryptoError::InvalidTagSize {
            expected: "the configured tag length",
            actual: 15,
        })
    );
    assert_eq!(untouched, sealed);

    let mut overlong_tag = [0u8; 17];
    overlong_tag[..16].copy_from_slice(&tag);
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut untouched, &overlong_tag, &nonce, aad),
        Err(CryptoError::InvalidTagSize {
            expected: "the configured tag length",
            actual: 17,
        })
    );
    assert_eq!(untouched, sealed);

    // Valid open recovers original plaintext.
    let mut recovered = sealed;
    cipher
        .open_in_place_separate_tag(&mut recovered, &tag, &nonce, aad)
        .unwrap();
    assert_eq!(recovered, plaintext);
}

#[test]
fn test_aes_ocb_enc_and_dec() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x0cb3_ae50_1234_5678);
    for _ in 0..1000 {
        let len = rng.random_range(100..4000);
        let mut pt = vec![0u8; len];
        rng.fill_bytes(pt.as_mut_slice());

        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut key);

        let cipher = Aes::new(&key).unwrap().to_ocb3::<16, 12>().unwrap();

        let mut ct = pt.clone();
        cipher
            .seal_in_place_append_tag(&mut ct, &nonce, &[])
            .unwrap();
        assert_ne!(&ct[..pt.len()], pt.as_slice());
        cipher.open_in_place(&mut ct, &nonce, &[]).unwrap();
        ct.truncate(ct.len() - cipher.tag_size());

        assert_eq!(pt, ct);
    }
}

#[test]
fn test_evpciph_aes_ocb() {
    let test_data = include_str!("evpciph_aes_ocb.txt");

    let mut current_test = TestVector::default();
    let mut test_vectors = Vec::new();

    for line in test_data.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            if current_test.is_complete() {
                test_vectors.push(current_test.clone());
                current_test = TestVector::default();
            }
            continue;
        }

        if let Some((key, value)) = line.split_once(" = ") {
            match key {
                "Cipher" => {
                    if value == "aes-128-ocb" {
                        current_test.cipher = value.to_string();
                    }
                }
                "Key" => current_test.key = value.to_string(),
                "IV" => current_test.iv = value.to_string(),
                "AAD" => current_test.aad = value.to_string(),
                "Tag" => current_test.tag = value.to_string(),
                "Plaintext" => current_test.pt = value.to_string(),
                "Ciphertext" => current_test.ct = value.to_string(),
                "Operation" => current_test.operation = Some(value.to_string()),
                "Result" => current_test.result = Some(value.to_string()),
                _ => {}
            }
        }
    }

    if current_test.is_complete() {
        test_vectors.push(current_test);
    }

    let mut failure_vectors = 0usize;

    for test_vector in test_vectors {
        if test_vector.cipher != "aes-128-ocb" {
            continue;
        }

        let key = hex::decode(&test_vector.key).unwrap();
        let iv = hex::decode(&test_vector.iv).unwrap();
        let aad = hex::decode(&test_vector.aad).unwrap();
        let plaintext = hex::decode(&test_vector.pt).unwrap();
        let expected_tag = hex::decode(&test_vector.tag).unwrap();
        let expected_ct = hex::decode(&test_vector.ct).unwrap();

        if iv.len() != 12 {
            continue;
        }

        if test_vector.operation.as_deref() == Some("DECRYPT")
            && test_vector.result.as_deref() == Some("CIPHERFINAL_ERROR")
        {
            match expected_tag.len() {
                12 => {
                    check_aes_ocb_decrypt_fail::<12>(&key, &iv, &aad, &expected_tag, &expected_ct)
                }
                16 => {
                    check_aes_ocb_decrypt_fail::<16>(&key, &iv, &aad, &expected_tag, &expected_ct)
                }
                _ => continue,
            }
            failure_vectors += 1;
            continue;
        }

        // The file carries both 12- and 16-byte tags; the tag length is a
        // const generic, so dispatch on it (the nonce is always 12 bytes for
        // these vectors).
        match expected_tag.len() {
            12 => check_aes_ocb::<12>(&key, &iv, &aad, &plaintext, &expected_tag, &expected_ct),
            16 => check_aes_ocb::<16>(&key, &iv, &aad, &plaintext, &expected_tag, &expected_ct),
            _ => continue,
        }
    }

    assert!(
        failure_vectors > 0,
        "expected at least one CIPHERFINAL_ERROR decrypt failure vector"
    );
}

/// Verify a negative decrypt vector fails authentication and zero-wipes its buffer.
fn check_aes_ocb_decrypt_fail<const TAG_SIZE: usize>(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    tag: &[u8],
    ciphertext: &[u8],
) {
    let cipher = EvpAeadCipher::new_aes_ocb3::<TAG_SIZE, 12>(key).unwrap();
    let mut attempt = ciphertext.to_vec();
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut attempt, tag, iv, aad),
        Err(CryptoError::AuthenticationFailed)
    );
    assert!(
        attempt.iter().all(|&b| b == 0),
        "OCB3 must zero-wipe buffer on authentication failure"
    );
}

/// Seal/open one vector and compare both the ciphertext and the tag.
fn check_aes_ocb<const TAG_SIZE: usize>(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    expected_tag: &[u8],
    expected_ct: &[u8],
) {
    let cipher = EvpAeadCipher::new_aes_ocb3::<TAG_SIZE, 12>(key).unwrap();

    let mut ct = plaintext.to_vec();
    let tag = cipher.seal_in_place_separate_tag(&mut ct, iv, aad).unwrap();

    let tag_hex = hex::encode(&tag);
    let want_hex = hex::encode(expected_tag);
    assert_eq!(
        tag.as_slice(),
        expected_tag,
        "tag mismatch: {want_hex} != {tag_hex}"
    );
    assert_eq!(
        ct,
        expected_ct,
        "ciphertext mismatch: {} != {}",
        hex::encode(expected_ct),
        hex::encode(&ct)
    );

    cipher
        .open_in_place_separate_tag(&mut ct, &tag, iv, aad)
        .unwrap();
    assert_eq!(ct, plaintext, "decryption mismatch");
}

#[derive(Debug, Clone, Default)]
struct TestVector {
    cipher: String,
    key: String,
    iv: String,
    aad: String,
    tag: String,
    pt: String,
    ct: String,
    operation: Option<String>,
    result: Option<String>,
}

impl TestVector {
    fn is_complete(&self) -> bool {
        !self.cipher.is_empty()
            && !self.key.is_empty()
            && !self.iv.is_empty()
            && !self.tag.is_empty()
    }
}
