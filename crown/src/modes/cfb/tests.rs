use super::{Cfb, CfbBitsCipher, CfbCipher};
use crate::error::CryptoError;
use crate::stream::StreamCipher;

const TEST_CASES: [[&str; 4]; 4] = [
    [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "6bc1bee22e409f96e93d7e117393172a",
        "3b3fd92eb72dad20333449f8e83cfb4a",
    ],
    [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "3B3FD92EB72DAD20333449F8E83CFB4A",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "c8a64537a0b3a93fcde3cdad9f1ce58b",
    ],
    [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "C8A64537A0B3A93FCDE3CDAD9F1CE58B",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "26751f67a3cbb140b1808cf187a4f4df",
    ],
    [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "26751F67A3CBB140B1808CF187A4F4DF",
        "f69f2445df4f9b17ad2b417be66c3710",
        "c04b05357c5d1c0eeac4c66f9ff7f2e6",
    ],
];

#[test]
fn test_cfb_vectors() {
    use crate::block::aes;

    for test in TEST_CASES {
        let [key, iv, pt, ct] = test;
        let key = hex::decode(key).unwrap();
        let iv = hex::decode(iv).unwrap();
        let pt = hex::decode(pt).unwrap();
        let ct = hex::decode(ct).unwrap();

        let mut block = aes::Aes::new(&key).unwrap().to_cfb_encryptor(&iv).unwrap();
        let mut dst = pt.to_vec();
        block.apply_keystream(&mut dst).unwrap();

        assert_eq!(dst, ct);

        let mut block = aes::Aes::new(&key).unwrap().to_cfb_decryptor(&iv).unwrap();
        let mut dst = dst.clone();
        block.apply_keystream(&mut dst).unwrap();
        assert_eq!(dst, pt);
    }
}

// AES-128-CFB1 / CFB8 golden vectors, generated with a locally built
// OpenSSL 3.5.8 CLI (`openssl enc -aes-128-cfb{1,8}`): key 000102..0f,
// IV fedcba9876543210fedcba9876543210, plaintext "Attack at dawn!!" x2.
#[test]
fn cfb1_cfb8_openssl_golden() {
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    let key = hex("000102030405060708090a0b0c0d0e0f");
    let iv = hex("fedcba9876543210fedcba9876543210");
    let pt = hex("41747461636b206174206461776e212141747461636b206174206461776e2121");
    let cases: [(&str, u8, &str); 2] = [
        (
            "cfb8",
            8,
            "36754b40cc4cad4c0f419cc28371f0c3de18d68c2c9cee0c6739fb73c7d75893",
        ),
        (
            "cfb1",
            1,
            "59ff5be18f21a126fedb94d8915b6c6a3a205834373190e80f9f6c41710a064e",
        ),
    ];
    for (name, bits, ct_hex) in cases {
        let aes = crate::block::aes::Aes::new(&key).unwrap();
        let expected = hex(ct_hex);
        // encrypt
        let mut buf = pt.clone();
        if bits == 8 {
            aes.clone()
                .to_cfb8_encryptor(&iv)
                .unwrap()
                .apply_keystream(&mut buf)
                .unwrap();
        } else {
            aes.clone()
                .to_cfb1_encryptor(&iv)
                .unwrap()
                .apply_keystream(&mut buf)
                .unwrap();
        }
        assert_eq!(buf, expected, "{name} encrypt");
        // decrypt
        if bits == 8 {
            aes.to_cfb8_decryptor(&iv)
                .unwrap()
                .apply_keystream(&mut buf)
                .unwrap();
        } else {
            aes.to_cfb1_decryptor(&iv)
                .unwrap()
                .apply_keystream(&mut buf)
                .unwrap();
        }
        assert_eq!(buf, pt, "{name} decrypt");
    }
}

#[test]
fn cfb_rejects_invalid_iv_size_and_bit_widths() {
    let aes = crate::block::aes::Aes::new(&[0x11u8; 16]).unwrap();
    let valid_iv = [0x22u8; 16];
    let iv_buf = [0x33u8; 32];

    for bad_len in [0usize, 1, 8, 15, 17, 32] {
        let bad_iv = &iv_buf[..bad_len];
        assert_eq!(
            CfbCipher::new_encryptor(aes.clone(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            CfbCipher::new_decryptor(aes.clone(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            aes.clone().to_cfb_encryptor(bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            aes.clone().to_cfb_decryptor(bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );

        assert_eq!(
            CfbBitsCipher::new_cfb1_encryptor(aes.clone(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            CfbBitsCipher::new_cfb1_decryptor(aes.clone(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            CfbBitsCipher::new_cfb8_encryptor(aes.clone(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            CfbBitsCipher::new_cfb8_decryptor(aes.clone(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            CfbBitsCipher::new_bits(aes.clone(), bad_iv, 1, false).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            CfbBitsCipher::new_bits(aes.clone(), bad_iv, 8, true).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
    }

    for bad_bits in [0u8, 2, 4, 16, 128] {
        for decrypt in [false, true] {
            assert_eq!(
                CfbBitsCipher::new_bits(aes.clone(), &valid_iv, bad_bits, decrypt).err(),
                Some(CryptoError::InvalidParameter(
                    crate::error::ParameterError::OutOfRange
                ))
            );
        }
    }
}

#[test]
fn cfb_chunked_streaming_parity() {
    let aes = crate::block::aes::Aes::new(&[0x42u8; 16]).unwrap();
    let iv = [0x99u8; 16];
    let pt: [u8; 67] = core::array::from_fn(|i| (i as u8).wrapping_mul(19).wrapping_add(5));

    // Full-block CFB chunked encrypt/decrypt matches one-shot.
    let mut one_shot = pt;
    CfbCipher::new_encryptor(aes.clone(), &iv)
        .unwrap()
        .apply_keystream(&mut one_shot)
        .unwrap();
    assert_ne!(one_shot, pt);

    let mut chunked = pt;
    let mut enc = CfbCipher::new_encryptor(aes.clone(), &iv).unwrap();
    for chunk in chunked.chunks_mut(7) {
        enc.apply_keystream(chunk).unwrap();
    }
    assert_eq!(chunked, one_shot);

    let mut dec = CfbCipher::new_decryptor(aes.clone(), &iv).unwrap();
    for chunk in chunked.chunks_mut(11) {
        dec.apply_keystream(chunk).unwrap();
    }
    assert_eq!(chunked, pt);

    // CFB1 and CFB8 chunked encrypt/decrypt matches one-shot.
    for bits in [1u8, 8] {
        let mut one_shot = pt;
        CfbBitsCipher::new_bits(aes.clone(), &iv, bits, false)
            .unwrap()
            .apply_keystream(&mut one_shot)
            .unwrap();
        assert_ne!(one_shot, pt);

        let mut chunked = pt;
        let mut enc = CfbBitsCipher::new_bits(aes.clone(), &iv, bits, false).unwrap();
        for chunk in chunked.chunks_mut(5) {
            enc.apply_keystream(chunk).unwrap();
        }
        assert_eq!(chunked, one_shot, "cfb{bits} encrypt");

        let mut dec = CfbBitsCipher::new_bits(aes.clone(), &iv, bits, true).unwrap();
        for chunk in chunked.chunks_mut(9) {
            dec.apply_keystream(chunk).unwrap();
        }
        assert_eq!(chunked, pt, "cfb{bits} decrypt");
    }
}
