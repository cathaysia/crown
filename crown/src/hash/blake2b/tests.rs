mod data;

use digest::Digest;

use super::{new512, tests::data::HASHES, Blake2bVariable};
use crate::{
    core::Update,
    hash::{DynHash, Hash, HashUser},
};

#[test]
fn test_hashes() {
    let key = hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f").unwrap();
    let mut input = [0u8; 255];
    (0..255).for_each(|i| {
        input[i] = i as u8;
    });

    for (i, expected) in HASHES.iter().enumerate() {
        let mut h = new512(Some(&key)).unwrap();
        h.update(&input[..i]);
        let sum = h.sum();
        assert_eq!(&hex::encode(sum), expected);
        h.reset();

        for j in 0..i {
            h.update(&input[j..j + 1]);
        }

        let sum = h.sum();
        assert_eq!(&hex::encode(sum), expected);
    }
}

#[test]
fn rustcrypto_blake2_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_B2B0);
    for iter in 0..256 {
        let s: usize = if iter < 8 {
            [0, 1, 63, 64, 127, 128, 129, 256][iter]
        } else {
            rng.random_range(0..1000)
        };
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);

        let this = &super::sum512(&buf);
        let rustcrypto = {
            let mut digest = blake2::Blake2b512::new();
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
fn blake2b_variable_sizes_and_errors() {
    use crate::error::CryptoError;
    use digest::{Update as _, VariableOutput};

    assert_eq!(
        Blake2bVariable::new(None, 0).err(),
        Some(CryptoError::InvalidHashSize(0))
    );
    assert_eq!(
        Blake2bVariable::new(None, 65).err(),
        Some(CryptoError::InvalidHashSize(65))
    );
    assert!(matches!(
        Blake2bVariable::new(Some(&[0u8; 65]), 64),
        Err(CryptoError::InvalidKeySize { actual: 65, .. })
    ));

    for out_len in [1usize, 16, 20, 32, 48, 63, 64] {
        for msg in [b"".as_slice(), b"abc", &[0x5Au8; 260]] {
            let mut ref_h = blake2::Blake2bVar::new(out_len).unwrap();
            ref_h.update(msg);
            let mut expected = vec![0u8; out_len];
            ref_h.finalize_variable(&mut expected).unwrap();

            let mut h = Blake2bVariable::new(None, out_len).unwrap();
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
