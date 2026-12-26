use cipher::KeyIvInit;

use super::Ctr;
use crate::stream::StreamCipher;

#[test]
fn rustcrypto_aes_ctr_interop() {
    let mut key = [0u8; 32];
    rand::fill(&mut key);
    let key = key;

    for _ in 0..1000 {
        let s: usize = rand::random_range(100..1000);
        let mut src = vec![0u8; s];
        rand::fill(src.as_mut_slice());
        let this = {
            let mut dst = src.clone();
            let mut ctr = crate::block::aes::Aes::new(&key)
                .unwrap()
                .to_ctr(&[0u8; 16])
                .unwrap();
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
