use digest::Digest;

use super::*;

#[test]
fn rustcrypto_blake2s_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_B250);
    for iter in 0..256 {
        let s: usize = if iter < 7 {
            [0, 1, 31, 32, 63, 64, 65][iter]
        } else {
            rng.random_range(0..1000)
        };
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);

        let this = &sum256(&buf);
        let rustcrypto = {
            let mut digest = blake2::Blake2s256::new();
            digest.update(&buf);
            digest.finalize()
        };

        assert_eq!(
            hex::encode(this),
            hex::encode(rustcrypto),
            "iter={iter} len={s}"
        );
    }
}

#[test]
fn blake2s_variable_sizes_and_errors() {
    use crate::core::Update;
    use crate::error::CryptoError;
    use crate::hash::DynHash;
    use digest::{Update as _, VariableOutput};

    assert_eq!(
        Blake2sVariable::new(None, 0).err(),
        Some(CryptoError::InvalidHashSize(0))
    );
    assert_eq!(
        Blake2sVariable::new(None, 33).err(),
        Some(CryptoError::InvalidHashSize(33))
    );
    assert!(matches!(
        Blake2sVariable::new(Some(&[0u8; 33]), 32),
        Err(CryptoError::InvalidKeySize { actual: 33, .. })
    ));

    for out_len in [1usize, 16, 20, 31, 32] {
        for msg in [b"".as_slice(), b"abc", &[0x5Au8; 130]] {
            let mut ref_h = blake2::Blake2sVar::new(out_len).unwrap();
            ref_h.update(msg);
            let mut expected = vec![0u8; out_len];
            ref_h.finalize_variable(&mut expected).unwrap();

            let mut h = Blake2sVariable::new(None, out_len).unwrap();
            h.update(msg);

            let mut small = vec![0xAAu8; out_len - 1];
            assert_eq!(
                h.finalize_into(&mut small),
                Err(CryptoError::BufferTooSmall)
            );
            assert!(small.iter().all(|&b| b == 0xAA));

            let mut big = vec![0xFFu8; out_len + 8];
            assert_eq!(h.finalize_into(&mut big).unwrap(), out_len);
            assert_eq!(&big[..out_len], expected.as_slice());
            assert!(big[out_len..].iter().all(|&b| b == 0xFF));
            #[cfg(feature = "alloc")]
            assert_eq!(h.finalize_vec(), expected);
        }
    }
}

#[test]
#[cfg(feature = "marshal")]
fn test_marsh_unmarsh() {
    use crate::core::Update;
    use crate::mac::hmac::Marshalable;

    let mut x = new256(None).unwrap();
    x.update(b"xxxxx");

    let status = x.marshal_binary().unwrap();

    let mut x_cloned = x.clone();
    let ret1 = x_cloned.sum();

    let mut x2 = new256(None).unwrap();
    x2.unmarshal_binary(&status).unwrap();
    let ret2 = x2.sum();

    assert_eq!(ret1, ret2);
}
