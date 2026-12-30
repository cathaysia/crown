use super::*;
#[cfg(feature = "legacy")]
use crate::legacy::envelope::EvpBlockLegacyExt;

fn check_cbc_roundtrip(cipher: &mut EvpBlockCipher, block_size: usize, non_miri_iters: usize) {
    const BOUNDARY_LENS: &[usize] = &[0, 1, 15, 16, 17, 32, 65];
    let lengths: alloc::vec::Vec<usize> = if cfg!(miri) {
        alloc::vec![0, 15, 16, 33]
    } else {
        BOUNDARY_LENS
            .iter()
            .copied()
            .chain((0..non_miri_iters).map(|i| 1 + (i * 37) % 999))
            .collect()
    };

    for (idx, len) in lengths.into_iter().enumerate() {
        let plaintext: alloc::vec::Vec<u8> = (0..len)
            .map(|j| ((idx.wrapping_mul(31) ^ j.wrapping_mul(17)) & 0xff) as u8)
            .collect();

        let mut ciphertext = plaintext.clone();
        cipher.encrypt_alloc(&mut ciphertext).unwrap();
        assert_eq!(ciphertext.len(), (len / block_size + 1) * block_size);
        assert_ne!(ciphertext, plaintext);

        cipher.decrypt_alloc(&mut ciphertext).unwrap();
        assert_eq!(plaintext, ciphertext);
    }

    assert_eq!(
        cipher.decrypt_alloc(&mut alloc::vec![]),
        Err(CryptoError::InvalidLength)
    );
    assert_eq!(
        cipher.decrypt_alloc(&mut alloc::vec![0u8; block_size - 1]),
        Err(CryptoError::InvalidLength)
    );
}

#[test]
fn test_aes_cbc() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(7));
    let iv: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(3));
    let mut cipher = EvpBlockCipher::new_aes_cbc(&key, &iv).unwrap();
    check_cbc_roundtrip(&mut cipher, 16, 1000);
}

#[cfg(feature = "legacy")]
#[test]
fn test_noekeon_cbc() {
    let key: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(11));
    let iv: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(5));
    let mut cipher = EvpBlockCipher::new_noekeon_cbc(&key, &iv).unwrap();
    check_cbc_roundtrip(&mut cipher, 16, 100);
}
