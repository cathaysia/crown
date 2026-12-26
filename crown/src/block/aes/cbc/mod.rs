mod encrypt;
pub use encrypt::*;

mod decrypt;
pub use decrypt::*;

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::modes::{BlockDecryptor, BlockEncryptor};
    use zeroize::Zeroize;

    #[test]
    fn aes_cbc_zeroize_clears_iv() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mut buf = [0x33u8; 32];

        let mut enc = AesCbcEncryptor::new(&key, &iv).unwrap();
        enc.encrypt(&mut buf).unwrap();
        assert_ne!(enc.iv, [0u8; 16]);
        enc.zeroize();
        assert_eq!(enc.iv, [0u8; 16]);

        let mut dec = AesCbcDecryptor::new(&key, &iv).unwrap();
        dec.decrypt(&mut buf).unwrap();
        assert_ne!(dec.iv, [0u8; 16]);
        dec.zeroize();
        assert_eq!(dec.iv, [0u8; 16]);
    }
}
