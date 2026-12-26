use cipher::KeyIvInit;
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

use super::{AesCtr, Ctr};
use crate::block::{aes::Aes, BlockCipher};
use crate::error::CryptoError;
use crate::stream::StreamCipher;

#[test]
fn rustcrypto_aes_ctr_interop() {
    let mut rng = StdRng::seed_from_u64(0xae5c_7a02_8765_4321);
    let mut key = [0u8; 32];
    rng.fill_bytes(&mut key);
    let key = key;

    for _ in 0..1000 {
        let s: usize = rng.random_range(100..1000);
        let mut src = vec![0u8; s];
        rng.fill_bytes(src.as_mut_slice());
        let this = {
            let mut dst = src.clone();
            let mut ctr = Aes::new(&key).unwrap().to_ctr(&[0u8; 16]).unwrap();
            ctr.apply_keystream(&mut dst).unwrap();
            dst
        };

        let rustcrypto = {
            let mut dst = src.clone();
            type Aes256Ctr64Be = ctr::Ctr64BE<aes::Aes256>;
            let mut cipher = Aes256Ctr64Be::new_from_slices(&key, &[0u8; 16]).unwrap();
            cipher::StreamCipher::apply_keystream(&mut cipher, &mut dst);
            dst
        };

        assert_eq!(this, rustcrypto);
    }
}

#[test]
fn aes_ctr_rejects_invalid_iv_size() {
    let key = [0x11u8; 16];
    let aes = Aes::new(&key).unwrap();
    let iv_buf = [0x22u8; 32];

    for bad_len in [0usize, 1, 12, 15, 17, 32] {
        assert_eq!(
            AesCtr::new(&key, &iv_buf[..bad_len]).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            AesCtr::from_cipher(aes.clone(), &iv_buf[..bad_len]).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            aes.clone().to_ctr(&iv_buf[..bad_len]).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
    }
}

#[test]
fn aes_ctr_128bit_counter_wraparound() {
    let key = [0x55u8; 16];
    let aes = Aes::new(&key).unwrap();
    let iv = [0xFFu8; 16];

    // 10 blocks (160 bytes) exercises both bulk multi-block paths and tail blocks
    // across the 0xFFFF..FFFF -> 0x0000..0000 128-bit counter wraparound.
    const BLOCKS: usize = 10;
    const LEN: usize = BLOCKS * 16;
    let mut expected_ks = [0u8; LEN];
    let mut ctr_val: u128 = u128::MAX;
    for chunk in expected_ks.chunks_mut(16) {
        chunk.copy_from_slice(&ctr_val.to_be_bytes());
        aes.encrypt_block(chunk).unwrap();
        ctr_val = ctr_val.wrapping_add(1);
    }

    let pt: [u8; LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(11));
    let mut expected_ct = pt;
    for (c, k) in expected_ct.iter_mut().zip(expected_ks.iter()) {
        *c ^= *k;
    }

    // One-shot across the 128-bit wraparound.
    let mut ct = pt;
    AesCtr::new(&key, &iv)
        .unwrap()
        .apply_keystream(&mut ct)
        .unwrap();
    assert_eq!(ct, expected_ct);

    // Unaligned chunked streaming across the exact wraparound boundary.
    let mut chunked = pt;
    let mut stream = AesCtr::new(&key, &iv).unwrap();
    stream.apply_keystream(&mut chunked[..13]).unwrap();
    stream.apply_keystream(&mut chunked[13..35]).unwrap();
    stream.apply_keystream(&mut chunked[35..]).unwrap();
    assert_eq!(chunked, expected_ct);
}
