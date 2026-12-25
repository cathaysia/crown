use data::AES_GCMTESTS;

use crate::block::aes::Aes;
use crate::block::sm4::Sm4;
use crate::error::CryptoError;

use super::{Aead, Gcm, GCM_MAX_PLAINTEXT_LEN};
mod data;

#[test]
fn test_gcm() {
    for test in AES_GCMTESTS {
        let [key, nonce, plaintext, ad, result] = test;
        let key = hex::decode(key).unwrap();
        let nonce = hex::decode(nonce).unwrap();
        let plaintext = hex::decode(plaintext).unwrap();
        let ad = hex::decode(ad).unwrap();
        let result = hex::decode(result).unwrap();
        let tag_size = result.len() - plaintext.len();

        let aes = Aes::new(&key).unwrap();
        if tag_size != 16 || nonce.len() != 12 {
            continue;
        }
        let aesgcm = aes.to_gcm().unwrap();
        let mut inout = plaintext.to_vec();
        aesgcm
            .seal_in_place_append_tag(&mut inout, &nonce, &ad)
            .unwrap();
        assert_eq!(inout, result);
    }
}

#[test]
fn gcm_generic_rejects_bad_nonce_and_tag_sizes() {
    assert_eq!(GCM_MAX_PLAINTEXT_LEN, (1u64 << 36) - 32);

    let gcm = Sm4::new(&[0x42u8; 16]).unwrap().to_gcm().unwrap();
    let nonce = [0x01u8; 12];
    let mut buf = *b"generic gcm test";
    let tag = gcm
        .seal_in_place_separate_tag(&mut buf, &nonce, b"aad")
        .unwrap();

    // Nonce errors never emit literal "N".
    assert_eq!(
        gcm.seal_in_place_separate_tag(&mut buf, &[0u8; 11], b"aad"),
        Err(CryptoError::InvalidNonceSize {
            expected: "configured nonce size",
            actual: 11,
        })
    );
    assert_eq!(
        gcm.open_in_place_separate_tag(&mut buf, &tag, &[0u8; 8], b"aad"),
        Err(CryptoError::InvalidNonceSize {
            expected: "configured nonce size",
            actual: 8,
        })
    );

    // Short tag rejected cleanly.
    assert_eq!(
        gcm.open_in_place_separate_tag(&mut buf, &tag[..15], &nonce, b"aad"),
        Err(CryptoError::InvalidTagSize {
            expected: "configured tag size",
            actual: 15,
        })
    );

    // Overlong tag rejected cleanly instead of silently truncating.
    let mut overlong_tag = [0u8; 17];
    overlong_tag[..16].copy_from_slice(&tag);
    assert_eq!(
        gcm.open_in_place_separate_tag(&mut buf, &overlong_tag, &nonce, b"aad"),
        Err(CryptoError::InvalidTagSize {
            expected: "configured tag size",
            actual: 17,
        })
    );

    // open_in_place with buffers shorter than tag_size returns AuthenticationFailed.
    for len in 0..16 {
        let mut short = alloc::vec![0u8; len];
        assert_eq!(
            gcm.open_in_place(&mut short, &nonce, b"aad"),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // Valid open succeeds.
    gcm.open_in_place_separate_tag(&mut buf, &tag, &nonce, b"aad")
        .unwrap();
    assert_eq!(&buf, b"generic gcm test");
}

#[test]
fn gcm_custom_tag_size_and_nonce_reject_mismatched_and_tampered_tags() {
    let aes_gcm = Aes::new(&[0x55u8; 16])
        .unwrap()
        .to_gcm_with_params::<12, 12>()
        .unwrap();
    let sm4_gcm = Sm4::new(&[0x55u8; 16])
        .unwrap()
        .to_gcm_with_params::<12, 12>()
        .unwrap();
    let nonce = [0x07u8; 12];

    fn verify_12_byte_tag(cipher: &impl Aead<12>, nonce: &[u8], expect_zero_wipe: bool) {
        // Test both short (generic) and 600-byte (stitched asm threshold) payloads.
        for len in [13usize, 600usize] {
            let plaintext: alloc::vec::Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let mut ct = plaintext.clone();
            let tag = cipher
                .seal_in_place_separate_tag(&mut ct, nonce, b"aad")
                .unwrap();
            let mut overlong = [0u8; 16];
            overlong[..12].copy_from_slice(&tag);

            assert_eq!(
                cipher.open_in_place_separate_tag(&mut ct, &tag[..11], nonce, b"aad"),
                Err(CryptoError::InvalidTagSize {
                    expected: "configured tag size",
                    actual: 11,
                })
            );
            assert_eq!(
                cipher.open_in_place_separate_tag(&mut ct, &overlong, nonce, b"aad"),
                Err(CryptoError::InvalidTagSize {
                    expected: "configured tag size",
                    actual: 16,
                })
            );

            // Tampered first/last tag byte and wrong AAD must fail authentication.
            for (bad_tag, bad_aad) in [
                (
                    {
                        let mut t = tag;
                        t[0] ^= 0x01;
                        t
                    },
                    &b"aad"[..],
                ),
                (
                    {
                        let mut t = tag;
                        t[11] ^= 0x80;
                        t
                    },
                    &b"aad"[..],
                ),
                (tag, &b"wrong-aad"[..]),
            ] {
                let mut attempt = ct.clone();
                assert_eq!(
                    cipher.open_in_place_separate_tag(&mut attempt, &bad_tag, nonce, bad_aad),
                    Err(CryptoError::AuthenticationFailed)
                );
                if expect_zero_wipe {
                    assert!(
                        attempt.iter().all(|&b| b == 0),
                        "AES-GCM must zero-wipe buffer on authentication failure (len={len})"
                    );
                }
            }

            let mut recovered = ct;
            cipher
                .open_in_place_separate_tag(&mut recovered, &tag, nonce, b"aad")
                .unwrap();
            assert_eq!(recovered, plaintext);
        }
    }

    verify_12_byte_tag(&aes_gcm, &nonce, true);
    verify_12_byte_tag(&sm4_gcm, &nonce, false);

    // Non-12-byte custom nonce (16 bytes) exercises GHASH J0 derivation and nonce enforcement.
    let aes_16n = Aes::new(&[0x55u8; 16])
        .unwrap()
        .to_gcm_with_params::<16, 16>()
        .unwrap();
    let sm4_16n = Sm4::new(&[0x55u8; 16])
        .unwrap()
        .to_gcm_with_params::<16, 16>()
        .unwrap();
    let nonce16 = [0x09u8; 16];
    for is_aes in [true, false] {
        let mut buf = *b"custom 16-byte nonce gcm";
        let tag = if is_aes {
            assert_eq!(
                aes_16n.seal_in_place_separate_tag(&mut buf, &[0u8; 12], b"aad"),
                Err(CryptoError::InvalidNonceSize {
                    expected: "configured nonce size",
                    actual: 12,
                })
            );
            aes_16n
                .seal_in_place_separate_tag(&mut buf, &nonce16, b"aad")
                .unwrap()
        } else {
            assert_eq!(
                sm4_16n.seal_in_place_separate_tag(&mut buf, &[0u8; 12], b"aad"),
                Err(CryptoError::InvalidNonceSize {
                    expected: "configured nonce size",
                    actual: 12,
                })
            );
            sm4_16n
                .seal_in_place_separate_tag(&mut buf, &nonce16, b"aad")
                .unwrap()
        };
        if is_aes {
            aes_16n
                .open_in_place_separate_tag(&mut buf, &tag, &nonce16, b"aad")
                .unwrap();
        } else {
            sm4_16n
                .open_in_place_separate_tag(&mut buf, &tag, &nonce16, b"aad")
                .unwrap();
        }
        assert_eq!(&buf, b"custom 16-byte nonce gcm");
    }
}
