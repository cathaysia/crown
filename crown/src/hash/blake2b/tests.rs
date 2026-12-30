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

macro_rules! ref_blake2b_keyed {
    ($out_ty:ty, $len:expr, $key:expr, $msg:expr) => {{
        use blake2::digest::{FixedOutput as _, KeyInit as _, Update as _};

        let mut mac = blake2::Blake2bMac::<$out_ty>::new_from_slice($key).unwrap();
        mac.update($msg);
        let tag = mac.finalize_fixed();
        let mut out = [0u8; $len];
        out.copy_from_slice(&tag);
        out
    }};
}

#[cfg(feature = "marshal")]
fn assert_marshal_roundtrip<H, const N: usize>(
    mut a: H,
    mut b: H,
    mut err_target: H,
    msg: &[u8],
    prefix_len: usize,
    expected: &[u8],
) where
    H: Hash<N> + crate::mac::hmac::Marshalable,
{
    use crate::error::CryptoError;

    let block_size = a.block_size();
    assert!(prefix_len > 2 * block_size);
    assert_ne!(prefix_len % block_size, 0);
    assert!(prefix_len < msg.len());

    a.update(&msg[..prefix_len]);
    let needed = a.marshal_size();
    let mut buf = [0u8; 512];
    assert_eq!(
        a.marshal_into(&mut buf[..needed - 1]),
        Err(CryptoError::BufferTooSmall)
    );
    let n = a.marshal_into(&mut buf).unwrap();
    assert_eq!(n, needed);

    let dirty = [0xFFu8; 3 * super::BLOCK_SIZE + 5];
    b.update(&dirty);
    b.unmarshal_binary(&buf[..n]).unwrap();

    a.update(&msg[prefix_len..]);
    b.update(&msg[prefix_len..]);
    assert_eq!(a.finalize().as_slice(), expected);
    assert_eq!(b.finalize().as_slice(), expected);

    let mut bad_magic = buf;
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        err_target.unmarshal_binary(&bad_magic[..n]),
        Err(CryptoError::InvalidHashIdentifier)
    );
    assert_eq!(
        err_target.unmarshal_binary(&buf[..n - 1]),
        Err(CryptoError::InvalidHashState)
    );
}

#[test]
fn unified_constructors_and_default() {
    use super::{Blake2b256, Blake2b384, Blake2b512};
    use crate::error::CryptoError;
    use blake2::digest::consts::{U32, U48, U64};

    let msg = b"the quick brown fox jumps over the lazy dog";
    let key = b"blake2b-key";

    let expected256 = blake2::Blake2b::<U32>::digest(msg);
    let expected256_keyed = ref_blake2b_keyed!(U32, 32, key, msg);
    let expected384 = blake2::Blake2b::<U48>::digest(msg);
    let expected384_keyed = ref_blake2b_keyed!(U48, 48, key, msg);
    let expected512 = blake2::Blake2b::<U64>::digest(msg);
    let expected512_keyed = ref_blake2b_keyed!(U64, 64, key, msg);

    let mut h256 = Blake2b256::new();
    h256.update(msg);
    assert_eq!(h256.finalize().as_slice(), &expected256[..]);
    let mut d256 = Blake2b256::default();
    d256.update(msg);
    assert_eq!(d256.finalize().as_slice(), &expected256[..]);
    let mut k256 = Blake2b256::new_keyed(key).unwrap();
    k256.update(msg);
    assert_eq!(k256.finalize(), expected256_keyed);
    assert_eq!(
        Blake2b256::new_keyed(&[0u8; 65]).err(),
        Some(CryptoError::InvalidKeySize {
            expected: "<= 64",
            actual: 65,
        })
    );

    let mut h384 = Blake2b384::new();
    h384.update(msg);
    assert_eq!(h384.finalize().as_slice(), &expected384[..]);
    let mut d384 = Blake2b384::default();
    d384.update(msg);
    assert_eq!(d384.finalize().as_slice(), &expected384[..]);
    let mut k384 = Blake2b384::new_keyed(key).unwrap();
    k384.update(msg);
    assert_eq!(k384.finalize(), expected384_keyed);
    assert_eq!(
        Blake2b384::new_keyed(&[0u8; 65]).err(),
        Some(CryptoError::InvalidKeySize {
            expected: "<= 64",
            actual: 65,
        })
    );

    let mut h512 = Blake2b512::new();
    h512.update(msg);
    assert_eq!(h512.finalize().as_slice(), &expected512[..]);
    let mut d512 = Blake2b512::default();
    d512.update(msg);
    assert_eq!(d512.finalize().as_slice(), &expected512[..]);
    let mut k512 = Blake2b512::new_keyed(key).unwrap();
    k512.update(msg);
    assert_eq!(k512.finalize(), expected512_keyed);
    assert_eq!(
        Blake2b512::new_keyed(&[0u8; 65]).err(),
        Some(CryptoError::InvalidKeySize {
            expected: "<= 64",
            actual: 65,
        })
    );

    #[cfg(feature = "marshal")]
    {
        let long_msg: [u8; 420] =
            core::array::from_fn(|i| (i.wrapping_mul(29).wrapping_add(7)) as u8);
        let prefix_len = 2 * super::BLOCK_SIZE + 13;

        assert_marshal_roundtrip(
            Blake2b256::new(),
            Blake2b256::new(),
            Blake2b256::new(),
            &long_msg,
            prefix_len,
            &blake2::Blake2b::<U32>::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Blake2b384::new(),
            Blake2b384::new(),
            Blake2b384::new(),
            &long_msg,
            prefix_len,
            &blake2::Blake2b::<U48>::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Blake2b512::new(),
            Blake2b512::new(),
            Blake2b512::new(),
            &long_msg,
            prefix_len,
            &blake2::Blake2b::<U64>::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Blake2b256::new_keyed(key).unwrap(),
            Blake2b256::new(),
            Blake2b256::new(),
            &long_msg,
            prefix_len,
            &ref_blake2b_keyed!(U32, 32, key, &long_msg),
        );
    }
}
