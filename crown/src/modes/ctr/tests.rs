use super::{Ctr, CtrCipher, STREAM_BUFFER_SIZE};
use crate::{
    block::{des::Des, sm4::Sm4, BlockCipher},
    error::CryptoError,
    stream::StreamCipher,
};
use cipher::KeyIvInit;
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

#[test]
fn rustcrypto_des_ctr_interop() {
    let mut rng = StdRng::seed_from_u64(0xde5c_7a01_1234_5678);
    let mut key = [0u8; 8];
    rng.fill_bytes(&mut key);
    let key = key;

    for _ in 0..1000 {
        let s: usize = rng.random_range(100..1000);
        let mut src = vec![0u8; s];
        rng.fill_bytes(src.as_mut_slice());
        let this = {
            let mut dst = src.clone();
            let mut ctr = Des::new(&key)
                .unwrap()
                .to_ctr(&[0u8; Des::BLOCK_SIZE])
                .unwrap();
            ctr.apply_keystream(&mut dst).unwrap();
            dst
        };

        let rustcrypto = {
            let mut dst = src.clone();
            type DesCtr64Be = ctr::Ctr64BE<des::Des>;
            let mut cipher = DesCtr64Be::new_from_slices(&key, &[0u8; Des::BLOCK_SIZE]).unwrap();
            cipher::StreamCipher::apply_keystream(&mut cipher, &mut dst);
            dst
        };

        assert_eq!(this, rustcrypto);
    }
}

#[test]
fn ctr_cipher_rejects_invalid_iv_size() {
    let iv_buf = [0xAAu8; 32];

    let sm4_key = [0x11u8; 16];
    for bad_len in [0usize, 1, 8, 15, 17, 32] {
        assert_eq!(
            CtrCipher::new(Sm4::new(&sm4_key).unwrap(), &iv_buf[..bad_len]).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            Sm4::new(&sm4_key).unwrap().to_ctr(&iv_buf[..bad_len]).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
    }

    let des = Des::new(&[0x22u8; 8]).unwrap();
    for bad_len in [0usize, 1, 7, 9, 16] {
        assert_eq!(
            CtrCipher::new(des.clone(), &iv_buf[..bad_len]).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
        assert_eq!(
            des.clone().to_ctr(&iv_buf[..bad_len]).err(),
            Some(CryptoError::InvalidIvSize(bad_len))
        );
    }
}

#[test]
fn ctr_cipher_128bit_counter_wraparound() {
    let key = [0x33u8; 16];
    let sm4 = Sm4::new(&key).unwrap();
    let iv = [0xFFu8; 16];

    // Expected keystream blocks for counters 0xFF..FF -> 0x00..00 -> 0x00..01.
    let mut expected_ks = [0u8; 48];
    expected_ks[..16].copy_from_slice(&[0xFFu8; 16]);
    expected_ks[16..32].copy_from_slice(&[0x00u8; 16]);
    expected_ks[32..48].copy_from_slice(&[0u8; 16]);
    expected_ks[47] = 1;
    for chunk in expected_ks.chunks_mut(16) {
        sm4.encrypt_block(chunk).unwrap();
    }

    let pt: [u8; 48] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(3));
    let mut expected_ct = pt;
    for (c, k) in expected_ct.iter_mut().zip(expected_ks.iter()) {
        *c ^= *k;
    }

    // One-shot across the 128-bit counter wraparound.
    let mut ct = pt;
    let mut ctr = CtrCipher::new(Sm4::new(&key).unwrap(), &iv).unwrap();
    ctr.apply_keystream(&mut ct).unwrap();
    assert_eq!(ct, expected_ct);

    // Unaligned chunked streaming across the exact wraparound boundary.
    let mut chunked = pt;
    let mut ctr_chunked = CtrCipher::new(sm4, &iv).unwrap();
    ctr_chunked.apply_keystream(&mut chunked[..11]).unwrap();
    ctr_chunked.apply_keystream(&mut chunked[11..29]).unwrap();
    ctr_chunked.apply_keystream(&mut chunked[29..]).unwrap();
    assert_eq!(chunked, expected_ct);
}

#[test]
fn ctr_cipher_chunked_streaming_across_refill_boundary() {
    assert_eq!(STREAM_BUFFER_SIZE, 512);

    let key = [0x44u8; 16];
    let iv: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_add(0x10));

    const LEN: usize = STREAM_BUFFER_SIZE * 2 + 73;
    let pt: [u8; LEN] = core::array::from_fn(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8);

    let mut one_shot = pt;
    CtrCipher::new(Sm4::new(&key).unwrap(), &iv)
        .unwrap()
        .apply_keystream(&mut one_shot)
        .unwrap();
    assert_ne!(one_shot, pt);

    // Fixed chunk sizes straddling block boundaries and STREAM_BUFFER_SIZE = 512.
    for chunk_size in [1usize, 7, 15, 16, 17, 31, 495, 496, 511, 512, 513] {
        let mut buf = pt;
        let mut ctr = CtrCipher::new(Sm4::new(&key).unwrap(), &iv).unwrap();
        for chunk in buf.chunks_mut(chunk_size) {
            ctr.apply_keystream(chunk).unwrap();
        }
        assert_eq!(buf, one_shot, "chunk_size={chunk_size}");
    }

    // Irregular schedule landing immediately before, on, and after the 512-byte refill boundary.
    let schedule = [1usize, 13, 482, 15, 1, 2, 16, 495, 1, 71];
    assert_eq!(schedule.iter().sum::<usize>(), LEN);
    let mut buf = pt;
    let mut ctr = CtrCipher::new(Sm4::new(&key).unwrap(), &iv).unwrap();
    let mut pos = 0;
    for &step in &schedule {
        ctr.apply_keystream(&mut buf[pos..pos + step]).unwrap();
        pos += step;
    }
    assert_eq!(buf, one_shot);

    // Decrypt back in a different chunking pattern.
    let mut dec = CtrCipher::new(Sm4::new(&key).unwrap(), &iv).unwrap();
    for chunk in buf.chunks_mut(29) {
        dec.apply_keystream(chunk).unwrap();
    }
    assert_eq!(buf, pt);
}
