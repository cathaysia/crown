use crate::{
    aead::{
        eax::{Eax, EaxCipher},
        Aead,
    },
    block::{aes::Aes, sm4::Sm4, BlockCipher},
    error::CryptoError,
};

#[test]
fn aes_eax_paper_vectors() {
    let vectors = [
        (
            "233952dee4d5ed5f9b9c6d6ff80ff478",
            "62ec67f9c3a4a407fcb2a8c49031a8b3",
            "6bfb914fd07eae6b",
            "",
            "",
            "e037830e8389f27b025a2d6527e79d01",
        ),
        (
            "91945d3f4dcbee0bf45ef52255f095a4",
            "becaf043b0a23d843194ba972c66debd",
            "fa3bfd4806eb53fa",
            "f7fb",
            "19dd",
            "5c4c9331049d0bdab0277408f67967e5",
        ),
        (
            "01f74ad64077f2e704c0f60ada3dd523",
            "70c3db4f0d26368400a10ed05d2bff5e",
            "234a3463c1264ac6",
            "1a47cb4933",
            "d851d5bae0",
            "3a59f238a23e39199dc9266626c40f80",
        ),
        (
            "8f3f52e3c75c58f5cb261f518f4ad30a",
            "",
            "",
            "",
            "",
            "5adbeefc8fa9cae2b9a6db3f5f6c82e9",
        ),
    ];

    for (key, nonce, aad, plaintext, ciphertext, tag) in vectors {
        let key = hex::decode(key).unwrap();
        let nonce = hex::decode(nonce).unwrap();
        let aad = hex::decode(aad).unwrap();
        let mut inout = hex::decode(plaintext).unwrap();
        let expected_ciphertext = hex::decode(ciphertext).unwrap();
        let expected_tag = hex::decode(tag).unwrap();
        let cipher = Aes::new(&key).unwrap().to_eax::<16>(nonce.len()).unwrap();

        let actual_tag = cipher
            .seal_in_place_separate_tag(&mut inout, &nonce, &aad)
            .unwrap();
        assert_eq!(inout, expected_ciphertext);
        assert_eq!(actual_tag.as_slice(), expected_tag);

        cipher
            .open_in_place_separate_tag(&mut inout, &actual_tag, &nonce, &aad)
            .unwrap();
        assert_eq!(inout, hex::decode(plaintext).unwrap());
    }
}

#[test]
fn authentication_failure_does_not_decrypt() {
    let key = [0x11; 16];
    let nonce = [0x22; 12];
    let aad = [0x33; 7];
    let cipher = Aes::new(&key).unwrap().to_eax::<16>(nonce.len()).unwrap();
    let mut ciphertext = [0x44; 31];
    let mut tag = cipher
        .seal_in_place_separate_tag(&mut ciphertext, &nonce, &aad)
        .unwrap();
    let original_ciphertext = ciphertext;
    tag[0] ^= 1;

    assert_eq!(
        cipher.open_in_place_separate_tag(&mut ciphertext, &tag, &nonce, &aad),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(ciphertext, original_ciphertext);
}

#[test]
fn eax_cipher_direct_constructor_matches_to_eax() {
    let key = [0x11u8; 16];
    let nonce = [0x22u8; 12];
    let aad = b"eax-aad";
    let plaintext = *b"direct EaxCipher::new roundtrip!";

    let direct_aes = EaxCipher::<Aes>::new(Aes::new(&key).unwrap(), nonce.len()).unwrap();
    let trait_aes = Aes::new(&key).unwrap().to_eax::<16>(nonce.len()).unwrap();
    let mut ct = plaintext;
    let mut ref_ct = plaintext;
    let tag = direct_aes
        .seal_in_place_separate_tag(&mut ct, &nonce, aad)
        .unwrap();
    let ref_tag = trait_aes
        .seal_in_place_separate_tag(&mut ref_ct, &nonce, aad)
        .unwrap();
    assert_ne!(ct, plaintext);
    assert_ne!(tag, [0u8; 16]);
    assert_eq!(ct, ref_ct);
    assert_eq!(tag, ref_tag);
    direct_aes
        .open_in_place_separate_tag(&mut ct, &tag, &nonce, aad)
        .unwrap();
    assert_eq!(ct, plaintext);

    let direct_sm4 = EaxCipher::<Sm4>::new(Sm4::new(&key).unwrap(), nonce.len()).unwrap();
    let trait_sm4 = Sm4::new(&key).unwrap().to_eax::<16>(nonce.len()).unwrap();
    let mut ct2 = plaintext;
    let mut ref_ct2 = plaintext;
    let tag2 = direct_sm4
        .seal_in_place_separate_tag(&mut ct2, &nonce, aad)
        .unwrap();
    let ref_tag2 = trait_sm4
        .seal_in_place_separate_tag(&mut ref_ct2, &nonce, aad)
        .unwrap();
    assert_ne!(ct2, plaintext);
    assert_ne!(tag2, [0u8; 16]);
    assert_eq!(ct2, ref_ct2);
    assert_eq!(tag2, ref_tag2);
    direct_sm4
        .open_in_place_separate_tag(&mut ct2, &tag2, &nonce, aad)
        .unwrap();
    assert_eq!(ct2, plaintext);
}

#[test]
fn eax_rejects_tampered_ciphertext_wrong_aad_and_wrong_tag_len() {
    let key = [0x55u8; 16];
    let nonce = [0x66u8; 12];
    let aad = b"eax-header";
    let plaintext = *b"authenticated eax payload bytes";
    let cipher = EaxCipher::<Aes>::new(Aes::new(&key).unwrap(), nonce.len()).unwrap();

    let mut sealed = plaintext;
    let tag = cipher
        .seal_in_place_separate_tag(&mut sealed, &nonce, aad)
        .unwrap();
    assert_ne!(sealed, plaintext);

    // Tampered ciphertext returns AuthenticationFailed without decrypting.
    let mut bad_ct = sealed;
    bad_ct[0] ^= 0x01;
    let expected_bad_ct = bad_ct;
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut bad_ct, &tag, &nonce, aad),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(bad_ct, expected_bad_ct);

    // Wrong AAD returns AuthenticationFailed without decrypting.
    let mut wrong_aad_ct = sealed;
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut wrong_aad_ct, &tag, &nonce, b"wrong-header"),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(wrong_aad_ct, sealed);

    // Short and overlong detached tags return InvalidTagSize without decrypting.
    let mut short_tag_ct = sealed;
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut short_tag_ct, &tag[..15], &nonce, aad),
        Err(CryptoError::InvalidTagSize {
            expected: "the configured tag length",
            actual: 15,
        })
    );
    assert_eq!(short_tag_ct, sealed);

    let mut overlong_tag = [0u8; 17];
    overlong_tag[..16].copy_from_slice(&tag);
    let mut long_tag_ct = sealed;
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut long_tag_ct, &overlong_tag, &nonce, aad),
        Err(CryptoError::InvalidTagSize {
            expected: "the configured tag length",
            actual: 17,
        })
    );
    assert_eq!(long_tag_ct, sealed);

    // Combined open_in_place with buffer shorter than tag size returns AuthenticationFailed.
    for len in 0..16 {
        let mut short_buf = alloc::vec![0u8; len];
        assert_eq!(
            cipher.open_in_place(&mut short_buf, &nonce, aad),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // Valid open recovers original plaintext.
    let mut recovered = sealed;
    cipher
        .open_in_place_separate_tag(&mut recovered, &tag, &nonce, aad)
        .unwrap();
    assert_eq!(recovered, plaintext);
}

#[test]
fn supports_truncated_tags() {
    let key = [0x11; 16];
    let nonce = [0x22; 12];
    let aad = [0x33; 7];
    let plaintext = [0x44; 31];
    let full_tag_cipher = Aes::new(&key).unwrap().to_eax::<16>(nonce.len()).unwrap();
    let short_tag_cipher = Aes::new(&key).unwrap().to_eax::<8>(nonce.len()).unwrap();
    let mut full_tag_ciphertext = plaintext;
    let mut short_tag_ciphertext = plaintext;

    let full_tag = full_tag_cipher
        .seal_in_place_separate_tag(&mut full_tag_ciphertext, &nonce, &aad)
        .unwrap();
    let short_tag = short_tag_cipher
        .seal_in_place_separate_tag(&mut short_tag_ciphertext, &nonce, &aad)
        .unwrap();

    assert_eq!(full_tag_ciphertext, short_tag_ciphertext);
    assert_eq!(short_tag, full_tag[..short_tag.len()]);
}

#[test]
fn validates_parameters() {
    struct Block8;

    impl BlockCipher for Block8 {
        fn block_size(&self) -> usize {
            8
        }

        fn encrypt_block(&self, _inout: &mut [u8]) -> crate::error::CryptoResult<()> {
            Ok(())
        }

        fn decrypt_block(&self, _inout: &mut [u8]) -> crate::error::CryptoResult<()> {
            Ok(())
        }
    }

    assert!(matches!(
        Aes::new(&[0; 16]).unwrap().to_eax::<0>(12),
        Err(CryptoError::InvalidTagSize { actual: 0, .. })
    ));
    assert!(matches!(
        EaxCipher::<Aes, 0>::new(Aes::new(&[0; 16]).unwrap(), 12),
        Err(CryptoError::InvalidTagSize { actual: 0, .. })
    ));
    assert!(matches!(
        Aes::new(&[0; 16]).unwrap().to_eax::<17>(12),
        Err(CryptoError::InvalidTagSize { actual: 17, .. })
    ));
    assert!(matches!(
        EaxCipher::<Aes, 17>::new(Aes::new(&[0; 16]).unwrap(), 12),
        Err(CryptoError::InvalidTagSize { actual: 17, .. })
    ));
    assert!(matches!(
        Block8.to_eax::<8>(12),
        Err(CryptoError::UnsupportedBlockSize(8))
    ));
    let cipher = Aes::new(&[0; 16]).unwrap().to_eax::<16>(12).unwrap();
    assert!(matches!(
        cipher.seal_in_place_separate_tag(&mut [], &[0; 11], &[]),
        Err(CryptoError::InvalidNonceSize { actual: 11, .. })
    ));
}
