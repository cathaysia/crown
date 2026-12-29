mod data;
use super::{ChaCha20Poly1305, XChaCha20Poly1305};
use chacha20poly1305::aead::AeadMutInPlace;
use rc4::KeyInit;

use crate::{aead::Aead, envelope::EvpAeadCipher};

#[test]
fn test_vector() {
    let (mut miri_12, mut miri_24) = (0usize, 0usize);
    for (idx, t) in data::CHACHA20_POLY1305_TESTS.into_iter().enumerate() {
        let [plaintext, aad, key, nonce, out] = t;
        if cfg!(miri) {
            if plaintext.len() > 400 {
                continue;
            }
            let count = match nonce.len() {
                24 => &mut miri_12,
                48 => &mut miri_24,
                n => panic!("unexpected hex nonce length {n} at vector {idx}"),
            };
            if *count >= 5 {
                continue;
            }
            *count += 1;
        }
        let key = hex::decode(key).unwrap();
        let nonce = hex::decode(nonce).unwrap();
        let aad = hex::decode(aad).unwrap();
        let plaintext = hex::decode(plaintext).unwrap();
        let cipher = match nonce.len() {
            12 => EvpAeadCipher::new_chacha20_poly1305(&key),
            24 => EvpAeadCipher::new_xchacha20_poly1305(&key),
            _ => unreachable!(),
        }
        .unwrap();

        let mut sealed = plaintext.clone();
        cipher
            .seal_in_place_append_tag(&mut sealed, &nonce, &aad)
            .unwrap();
        assert_eq!(hex::encode(&sealed), out);

        let mut opened = sealed.clone();
        let decrypted = cipher
            .open_in_place(&mut opened, &nonce, &aad)
            .unwrap_or_else(|_| panic!("failed to decrypt ciphertext: {idx}"));
        assert_eq!(decrypted, plaintext);

        if !aad.is_empty() {
            let mut bad_aad = aad.clone();
            let flip = idx % bad_aad.len();
            bad_aad[flip] ^= 0x80;
            let mut tampered = sealed.clone();
            assert_eq!(
                cipher.open_in_place(&mut tampered, &nonce, &bad_aad),
                Err(crate::error::CryptoError::AuthenticationFailed),
                "aad tamper accepted: {idx}"
            );
        }

        {
            let mut bad_nonce = nonce.clone();
            let flip = idx % bad_nonce.len();
            bad_nonce[flip] ^= 0x80;
            let mut tampered = sealed.clone();
            assert_eq!(
                cipher.open_in_place(&mut tampered, &bad_nonce, &aad),
                Err(crate::error::CryptoError::AuthenticationFailed),
                "nonce tamper accepted: {idx}"
            );
        }

        {
            let mut tampered = sealed.clone();
            let flip = idx % tampered.len();
            tampered[flip] ^= 0x80;
            assert_eq!(
                cipher.open_in_place(&mut tampered, &nonce, &aad),
                Err(crate::error::CryptoError::AuthenticationFailed),
                "ciphertext/tag tamper accepted: {idx}"
            );
        }
    }
    if cfg!(miri) {
        assert_eq!(
            miri_12, 5,
            "expected 5 ChaCha20-Poly1305 vectors under Miri"
        );
        assert_eq!(
            miri_24, 5,
            "expected 5 XChaCha20-Poly1305 vectors under Miri"
        );
    }
}

#[test]
fn rustcrypto_chacha20poly1305_interop() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(19).wrapping_add(0x13));
    let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(0x41));
    let aad_cases: [&[u8]; 2] = [&[], b"interop-aad-17byt"];

    let lengths: Vec<usize> = if cfg!(miri) {
        vec![0, 15, 64, 129]
    } else {
        [0, 1, 15, 16, 17, 63, 64, 65]
            .into_iter()
            .chain((0..1000).map(|i| 100 + (i * 257) % 900))
            .collect()
    };

    for (iter, s) in lengths.into_iter().enumerate() {
        let aad = aad_cases[iter % aad_cases.len()];
        let src: Vec<u8> = (0..s)
            .map(|j| ((iter.wrapping_mul(29) ^ j.wrapping_mul(13)) & 0xff) as u8)
            .collect();

        let mut ct = src.clone();
        ChaCha20Poly1305::new(&key)
            .unwrap()
            .seal_in_place_append_tag(&mut ct, &nonce, aad)
            .unwrap();
        let mut rc_pt = ct.clone();
        chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .decrypt_in_place(&nonce.into(), aad, &mut rc_pt)
            .unwrap();
        assert_eq!(src, rc_pt);

        let mut rc_ct = src.clone();
        chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .encrypt_in_place(&nonce.into(), aad, &mut rc_ct)
            .unwrap();
        let crown_pt = ChaCha20Poly1305::new(&key)
            .unwrap()
            .open_in_place(&mut rc_ct, &nonce, aad)
            .unwrap();
        assert_eq!(crown_pt, src.as_slice());
    }
}

#[test]
fn rustcrypto_xchacha20poly1305_interop() {
    let key: [u8; XChaCha20Poly1305::KEY_SIZE] =
        core::array::from_fn(|i| (i as u8).wrapping_mul(23).wrapping_add(0x27));
    let nonce: [u8; XChaCha20Poly1305::NONCE_SIZE] =
        core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0x53));
    let aad_cases: [&[u8]; 2] = [&[], b"xchacha-interop-aad"];

    let lengths: Vec<usize> = if cfg!(miri) {
        vec![0, 15, 64, 129]
    } else {
        [0, 1, 15, 16, 17, 63, 64, 65]
            .into_iter()
            .chain((0..1000).map(|i| 100 + (i * 257) % 900))
            .collect()
    };

    for (iter, s) in lengths.into_iter().enumerate() {
        let aad = aad_cases[iter % aad_cases.len()];
        let src: Vec<u8> = (0..s)
            .map(|j| ((iter.wrapping_mul(31) ^ j.wrapping_mul(17)) & 0xff) as u8)
            .collect();

        let mut ct = src.clone();
        XChaCha20Poly1305::new(&key)
            .unwrap()
            .seal_in_place_append_tag(&mut ct, &nonce, aad)
            .unwrap();
        let mut rc_pt = ct.clone();
        chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .decrypt_in_place(&nonce.into(), aad, &mut rc_pt)
            .unwrap();
        assert_eq!(src, rc_pt);

        let mut rc_ct = src.clone();
        chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .encrypt_in_place(&nonce.into(), aad, &mut rc_ct)
            .unwrap();
        let crown_pt = XChaCha20Poly1305::new(&key)
            .unwrap()
            .open_in_place(&mut rc_ct, &nonce, aad)
            .unwrap();
        assert_eq!(crown_pt, src.as_slice());
    }
}
