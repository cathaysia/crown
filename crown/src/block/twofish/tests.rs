#![allow(clippy::chunks_exact_to_as_chunks)]

use cipher::KeyInit;

use super::Twofish;
use crate::block::BlockCipher;

#[test]
fn rustcrypto_twofish_interop() {
    let mut key = [0u8; 32];
    rand::fill(&mut key);
    let key = key;

    for _ in 0..1000 {
        let mut src = [0u8; 4];

        rand::fill(src.as_mut_slice());
        let this = {
            let mut dst = src;
            let cipher = super::Twofish::new(&key).unwrap();

            for i in (0..src.len()).step_by(Twofish::BLOCK_SIZE) {
                let end = (i + Twofish::BLOCK_SIZE).min(src.len());
                if end - i == Twofish::BLOCK_SIZE {
                    cipher.encrypt_block(&mut dst[i..end]).unwrap();
                }
            }
            dst
        };

        let rustcrypto = {
            let mut dst = src;
            let cipher = twofish::Twofish::new(&key.into());

            for chunk in dst.chunks_exact_mut(Twofish::BLOCK_SIZE) {
                cipher::BlockEncrypt::encrypt_block(&cipher, chunk.into());
            }
            dst
        };

        assert_eq!(this, rustcrypto);
    }
}
