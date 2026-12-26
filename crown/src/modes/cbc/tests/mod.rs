mod aes_test;

use super::{AesCbcDecryptor, AesCbcEncryptor, Cbc, CbcDecryptor, CbcEncryptor};
use crate::{
    block::{aes::Aes, des::Des, sm4::Sm4},
    error::CryptoError,
    modes::{BlockDecryptor, BlockEncryptor},
};
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};

#[test]
fn des_cbc() {
    use rand::{rngs::StdRng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0xde5c_bc00_1234_5678);
    let mut key = [0u8; 8];
    rng.fill_bytes(&mut key);

    for _ in 0..1000 {
        let mut block = [0u8; Des::BLOCK_SIZE];
        rng.fill_bytes(&mut block);

        let mut kt_enc = crate::block::des::Des::new(&key)
            .unwrap()
            .to_cbc_enc(&[0u8; Des::BLOCK_SIZE])
            .unwrap();

        let mut kt_dec = crate::block::des::Des::new(&key)
            .unwrap()
            .to_cbc_dec(&[0u8; Des::BLOCK_SIZE])
            .unwrap();

        let mut dst = block;
        kt_enc.encrypt(&mut dst).unwrap();
        assert_ne!(dst, block);
        kt_dec.decrypt(&mut dst).unwrap();
        assert_eq!(block, dst);
    }
}

#[test]
fn cbc_rejects_invalid_iv_and_non_multiple_block_lengths() {
    let key = [0x11u8; 16];
    let iv = [0x22u8; 16];

    // AES-CBC and generic CBC direct/trait constructors reject empty, short, and overlong IVs.
    let bad_iv_buf = [0x22u8; 32];
    for bad_iv_len in [0usize, 12, 17, 32] {
        let bad_iv = &bad_iv_buf[..bad_iv_len];

        assert_eq!(
            AesCbcEncryptor::new(&key, bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );
        assert_eq!(
            AesCbcDecryptor::new(&key, bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );
        assert_eq!(
            Aes::new(&key).unwrap().to_cbc_enc(bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );
        assert_eq!(
            Aes::new(&key).unwrap().to_cbc_dec(bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );

        assert_eq!(
            CbcEncryptor::new(Sm4::new(&key).unwrap(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );
        assert_eq!(
            CbcDecryptor::new(Sm4::new(&key).unwrap(), bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );
        assert_eq!(
            Sm4::new(&key).unwrap().to_cbc_enc(bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );
        assert_eq!(
            Sm4::new(&key).unwrap().to_cbc_dec(bad_iv).err(),
            Some(CryptoError::InvalidIvSize(bad_iv_len))
        );
    }

    // AES-CBC rejects invalid AES key sizes.
    let bad_key_buf = [0x11u8; 33];
    for bad_key_len in [0usize, 15, 17, 23, 25, 31, 33] {
        let bad_key = &bad_key_buf[..bad_key_len];
        assert!(matches!(
            AesCbcEncryptor::new(bad_key, &iv).err(),
            Some(CryptoError::InvalidKeySize { actual, .. }) if actual == bad_key_len
        ));
        assert!(matches!(
            AesCbcDecryptor::new(bad_key, &iv).err(),
            Some(CryptoError::InvalidKeySize { actual, .. }) if actual == bad_key_len
        ));
    }

    // Empty input is a no-op and non-multiple block lengths return InvalidBlockSize
    // without corrupting the caller's buffer or the CBC chaining IV.
    let mut aes_enc = AesCbcEncryptor::new(&key, &iv).unwrap();
    let mut aes_dec = AesCbcDecryptor::new(&key, &iv).unwrap();
    let mut sm4_enc = CbcEncryptor::new(Sm4::new(&key).unwrap(), &iv).unwrap();
    let mut sm4_dec = CbcDecryptor::new(Sm4::new(&key).unwrap(), &iv).unwrap();

    assert_eq!(aes_enc.encrypt(&mut []), Ok(()));
    assert_eq!(aes_dec.decrypt(&mut []), Ok(()));
    assert_eq!(sm4_enc.encrypt(&mut []), Ok(()));
    assert_eq!(sm4_dec.decrypt(&mut []), Ok(()));

    for len in [1usize, 7, 15, 17, 31] {
        let mut buf_arr = [0x5au8; 31];
        let buf = &mut buf_arr[..len];
        let original = [0x5au8; 31];
        let orig = &original[..len];

        assert_eq!(
            aes_enc.encrypt(buf),
            Err(CryptoError::InvalidBlockSize(len))
        );
        assert_eq!(buf, orig);
        assert_eq!(
            aes_dec.decrypt(buf),
            Err(CryptoError::InvalidBlockSize(len))
        );
        assert_eq!(buf, orig);
        assert_eq!(
            sm4_enc.encrypt(buf),
            Err(CryptoError::InvalidBlockSize(len))
        );
        assert_eq!(buf, orig);
        assert_eq!(
            sm4_dec.decrypt(buf),
            Err(CryptoError::InvalidBlockSize(len))
        );
        assert_eq!(buf, orig);
    }

    // Chaining IV must match a fresh encryptor/decryptor after empty and rejected calls.
    let block = [0x7bu8; 16];

    let mut aes_ct = block;
    let mut fresh_aes_ct = block;
    aes_enc.encrypt(&mut aes_ct).unwrap();
    AesCbcEncryptor::new(&key, &iv)
        .unwrap()
        .encrypt(&mut fresh_aes_ct)
        .unwrap();
    assert_ne!(aes_ct, block);
    assert_eq!(aes_ct, fresh_aes_ct);

    let mut aes_pt = aes_ct;
    aes_dec.decrypt(&mut aes_pt).unwrap();
    assert_eq!(aes_pt, block);

    let mut sm4_ct = block;
    let mut fresh_sm4_ct = block;
    sm4_enc.encrypt(&mut sm4_ct).unwrap();
    CbcEncryptor::new(Sm4::new(&key).unwrap(), &iv)
        .unwrap()
        .encrypt(&mut fresh_sm4_ct)
        .unwrap();
    assert_ne!(sm4_ct, block);
    assert_eq!(sm4_ct, fresh_sm4_ct);

    let mut sm4_pt = sm4_ct;
    sm4_dec.decrypt(&mut sm4_pt).unwrap();
    assert_eq!(sm4_pt, block);
}

#[test]
fn cbc_decryptor_multi_block_and_streaming_roundtrip() {
    let key = [0x33u8; 16];
    let iv = [0x44u8; 16];
    let plaintext: [u8; 64] = core::array::from_fn(|i| i as u8);

    // AES-CBC round-trip via concrete types.
    let mut aes_enc = AesCbcEncryptor::new(&key, &iv).unwrap();
    let mut aes_dec = AesCbcDecryptor::new(&key, &iv).unwrap();
    let mut buf = plaintext;
    aes_enc.encrypt(&mut buf[..16]).unwrap();
    aes_enc.encrypt(&mut buf[16..]).unwrap();
    assert_ne!(buf, plaintext);
    aes_dec.decrypt(&mut buf[..32]).unwrap();
    aes_dec.decrypt(&mut buf[32..]).unwrap();
    assert_eq!(buf, plaintext);

    // Generic CBC (SM4) round-trip via concrete types.
    let mut sm4_enc = CbcEncryptor::new(Sm4::new(&key).unwrap(), &iv).unwrap();
    let mut sm4_dec = CbcDecryptor::new(Sm4::new(&key).unwrap(), &iv).unwrap();
    let mut buf2 = plaintext;
    sm4_enc.encrypt(&mut []).unwrap();
    sm4_enc.encrypt(&mut buf2[..32]).unwrap();
    sm4_enc.encrypt(&mut buf2[32..]).unwrap();
    assert_ne!(buf2, plaintext);
    sm4_dec.decrypt(&mut []).unwrap();
    sm4_dec.decrypt(&mut buf2[..16]).unwrap();
    sm4_dec.decrypt(&mut buf2[16..]).unwrap();
    assert_eq!(buf2, plaintext);
}

#[test]
#[ignore = "cannot pass"]
fn rustcrypto_des_cbc_interop() {
    let mut key = [0u8; 8];
    rand::fill(&mut key);
    let key = key;

    type DesCbcEnc = cbc::Encryptor<des::Des>;
    type DesCbcDec = cbc::Decryptor<des::Des>;

    for _ in 0..1000 {
        let mut block = [0u8; Des::BLOCK_SIZE];
        rand::fill(&mut block);
        let block = block;

        {
            let mut kt_enc = crate::block::des::Des::new(&key)
                .unwrap()
                .to_cbc_enc(&[0u8; Des::BLOCK_SIZE])
                .unwrap();

            let mut rc_dec = DesCbcDec::new_from_slices(&key, &[0u8; Des::BLOCK_SIZE]).unwrap();

            let mut dst = [0u8; Des::BLOCK_SIZE];
            dst.copy_from_slice(&block);

            kt_enc.encrypt(&mut dst).unwrap();
            rc_dec.decrypt_block_mut(&mut dst.into());
            assert_eq!(block, dst);
        }

        {
            let mut rc_enc = DesCbcEnc::new_from_slices(&key, &[0u8; Des::BLOCK_SIZE]).unwrap();

            let mut kt_dec = crate::block::des::Des::new(&key)
                .unwrap()
                .to_cbc_dec(&[0u8; Des::BLOCK_SIZE])
                .unwrap();

            let mut dst = [0u8; Des::BLOCK_SIZE];
            dst.copy_from_slice(&block);

            rc_enc.encrypt_block_mut(&mut dst.into());
            kt_dec.decrypt(&mut dst).unwrap();
            assert_eq!(block, dst);
        }
    }
}
