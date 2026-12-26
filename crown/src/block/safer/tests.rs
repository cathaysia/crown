use super::*;
use crate::block::BlockCipher;
use crate::error::CryptoError;
use zeroize::Zeroize;

#[test]
fn test_safer_k64() {
    let pt = [1, 2, 3, 4, 5, 6, 7, 8];
    let key = [8, 7, 6, 5, 4, 3, 2, 1];
    let expected_ct = [200, 242, 156, 221, 135, 120, 62, 217];

    let cipher = Safer::new_k64(&key, 6).unwrap();
    let mut buf = pt;
    cipher.encrypt_block(&mut buf).unwrap();
    assert_eq!(buf, expected_ct);

    cipher.decrypt_block(&mut buf).unwrap();
    assert_eq!(buf, pt);
}

#[test]
fn test_safer_sk64() {
    let pt = [1, 2, 3, 4, 5, 6, 7, 8];
    let key = [1, 2, 3, 4, 5, 6, 7, 8];
    let expected_ct = [95, 206, 155, 162, 5, 132, 56, 199];

    let cipher = Safer::new_sk64(&key, 6).unwrap();
    let mut buf = pt;
    cipher.encrypt_block(&mut buf).unwrap();
    assert_eq!(buf, expected_ct);

    cipher.decrypt_block(&mut buf).unwrap();
    assert_eq!(buf, pt);
}

#[test]
fn test_safer_sk128() {
    let pt = [1, 2, 3, 4, 5, 6, 7, 8];
    let key = [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
    let expected_ct = [255, 120, 17, 228, 179, 167, 46, 113];

    let cipher = Safer::new_sk128(&key, 0).unwrap();
    let mut buf = pt;
    cipher.encrypt_block(&mut buf).unwrap();
    assert_eq!(buf, expected_ct);

    cipher.decrypt_block(&mut buf).unwrap();
    assert_eq!(buf, pt);
}

#[test]
fn test_safer_k128_setup() {
    let pt = [1, 2, 3, 4, 5, 6, 7, 8];

    // Default rounds (0 -> 10) encrypts to a distinct ciphertext and round-trips cleanly.
    let key = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let cipher = Safer::new_k128(&key, 0).unwrap();
    assert_eq!(cipher.rounds, 10);
    let mut buf = pt;
    cipher.encrypt_block(&mut buf).unwrap();
    assert_ne!(buf, pt);
    cipher.decrypt_block(&mut buf).unwrap();
    assert_eq!(buf, pt);

    // By Massey's SAFER K-128 design, duplicating an 8-byte key across both halves
    // with 6 rounds is identical to SAFER K-64 (LibTomCrypt KAT).
    let compat_key = [8, 7, 6, 5, 4, 3, 2, 1, 8, 7, 6, 5, 4, 3, 2, 1];
    let compat_cipher = Safer::new_k128(&compat_key, 6).unwrap();
    let expected_k64_ct = [200, 242, 156, 221, 135, 120, 62, 217];
    let mut compat_buf = pt;
    compat_cipher.encrypt_block(&mut compat_buf).unwrap();
    assert_eq!(compat_buf, expected_k64_ct);
    compat_cipher.decrypt_block(&mut compat_buf).unwrap();
    assert_eq!(compat_buf, pt);
}

#[test]
fn safer_rejects_invalid_params_and_zeroizes() {
    let key_buf = [0x5Au8; 17];
    for bad_len in [0usize, 7, 9, 16] {
        assert_eq!(
            Safer::new_k64(&key_buf[..bad_len], 6).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "8",
                actual: bad_len,
            })
        );
        assert_eq!(
            Safer::new_sk64(&key_buf[..bad_len], 6).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "8",
                actual: bad_len,
            })
        );
    }

    for bad_len in [0usize, 8, 15, 17] {
        assert_eq!(
            Safer::new_k128(&key_buf[..bad_len], 10).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "16",
                actual: bad_len,
            })
        );
        assert_eq!(
            Safer::new_sk128(&key_buf[..bad_len], 10).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "16",
                actual: bad_len,
            })
        );
    }

    for bad_rounds in [1u8, 5, 14, 255] {
        assert_eq!(
            Safer::new_k64(&key_buf[..8], bad_rounds).err(),
            Some(CryptoError::InvalidRound(bad_rounds as usize))
        );
        assert_eq!(
            Safer::new_sk64(&key_buf[..8], bad_rounds).err(),
            Some(CryptoError::InvalidRound(bad_rounds as usize))
        );
        assert_eq!(
            Safer::new_k128(&key_buf[..16], bad_rounds).err(),
            Some(CryptoError::InvalidRound(bad_rounds as usize))
        );
        assert_eq!(
            Safer::new_sk128(&key_buf[..16], bad_rounds).err(),
            Some(CryptoError::InvalidRound(bad_rounds as usize))
        );
    }

    let mut cipher = Safer::new_sk128(&key_buf[..16], 0).unwrap();
    let mut bad_block = [0u8; 9];
    for bad_len in [0usize, 7, 9] {
        assert_eq!(
            cipher.encrypt_block(&mut bad_block[..bad_len]),
            Err(CryptoError::InvalidBlockSize(bad_len))
        );
        assert_eq!(
            cipher.decrypt_block(&mut bad_block[..bad_len]),
            Err(CryptoError::InvalidBlockSize(bad_len))
        );
    }

    // Confirm non-zero key schedule state before zeroize, then verify complete clearing.
    assert_eq!(cipher.rounds, 10);
    assert!(!cipher.expanded_key.is_empty());
    assert!(cipher.expanded_key.iter().any(|&b| b != 0));

    cipher.zeroize();
    assert_eq!(cipher.rounds, 0);
    assert!(cipher.expanded_key.is_empty());
    assert!(cipher.expanded_key.iter().all(|&b| b == 0));
}
