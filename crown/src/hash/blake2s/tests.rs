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

macro_rules! ref_blake2s_keyed {
    ($out_ty:ty, $len:expr, $key:expr, $msg:expr) => {{
        use blake2::digest::{FixedOutput as _, KeyInit as _, Update as _};

        let mut mac = blake2::Blake2sMac::<$out_ty>::new_from_slice($key).unwrap();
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
    let mut buf = [0u8; 256];
    assert_eq!(
        a.marshal_into(&mut buf[..needed - 1]),
        Err(CryptoError::BufferTooSmall)
    );
    let n = a.marshal_into(&mut buf).unwrap();
    assert_eq!(n, needed);

    let dirty = [0xFFu8; 3 * BLOCK_SIZE + 5];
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
#[cfg(feature = "marshal")]
fn test_marsh_unmarsh() {
    let msg: [u8; 220] = core::array::from_fn(|i| (i.wrapping_mul(53).wrapping_add(19)) as u8);
    let prefix_len = 2 * BLOCK_SIZE + 13;
    let expected = blake2::Blake2s256::digest(msg);

    assert_marshal_roundtrip(
        new256(None).unwrap(),
        new256(None).unwrap(),
        new256(None).unwrap(),
        &msg,
        prefix_len,
        &expected[..],
    );
}

#[test]
fn unified_constructors_and_default() {
    use crate::error::CryptoError;
    use blake2::digest::consts::{U16, U24, U32};

    let msg = b"the quick brown fox jumps over the lazy dog";
    let key = b"blake2s-key";

    let expected128 = blake2::Blake2s::<U16>::digest(msg);
    let expected128_keyed = ref_blake2s_keyed!(U16, 16, key, msg);
    let expected192 = blake2::Blake2s::<U24>::digest(msg);
    let expected192_keyed = ref_blake2s_keyed!(U24, 24, key, msg);
    let expected256 = blake2::Blake2s::<U32>::digest(msg);
    let expected256_keyed = ref_blake2s_keyed!(U32, 32, key, msg);

    let mut h128 = Blake2s128::new();
    h128.update(msg);
    assert_eq!(h128.finalize().as_slice(), &expected128[..]);
    let mut d128 = Blake2s128::default();
    d128.update(msg);
    assert_eq!(d128.finalize().as_slice(), &expected128[..]);
    let mut k128 = Blake2s128::new_keyed(key).unwrap();
    k128.update(msg);
    assert_eq!(k128.finalize(), expected128_keyed);
    assert_eq!(
        Blake2s128::new_keyed(&[0u8; 33]).err(),
        Some(CryptoError::InvalidKeySize {
            expected: "<= 32",
            actual: 33,
        })
    );

    let mut h192 = Blake2s192::new();
    h192.update(msg);
    assert_eq!(h192.finalize().as_slice(), &expected192[..]);
    let mut d192 = Blake2s192::default();
    d192.update(msg);
    assert_eq!(d192.finalize().as_slice(), &expected192[..]);
    let mut k192 = Blake2s192::new_keyed(key).unwrap();
    k192.update(msg);
    assert_eq!(k192.finalize(), expected192_keyed);
    assert_eq!(
        Blake2s192::new_keyed(&[0u8; 33]).err(),
        Some(CryptoError::InvalidKeySize {
            expected: "<= 32",
            actual: 33,
        })
    );

    let mut h256 = Blake2s256::new();
    h256.update(msg);
    assert_eq!(h256.finalize().as_slice(), &expected256[..]);
    let mut d256 = Blake2s256::default();
    d256.update(msg);
    assert_eq!(d256.finalize().as_slice(), &expected256[..]);
    let mut k256 = Blake2s256::new_keyed(key).unwrap();
    k256.update(msg);
    assert_eq!(k256.finalize(), expected256_keyed);
    assert_eq!(
        Blake2s256::new_keyed(&[0u8; 33]).err(),
        Some(CryptoError::InvalidKeySize {
            expected: "<= 32",
            actual: 33,
        })
    );

    #[cfg(feature = "marshal")]
    {
        let long_msg: [u8; 220] =
            core::array::from_fn(|i| (i.wrapping_mul(23).wrapping_add(5)) as u8);
        let prefix_len = 2 * BLOCK_SIZE + 13;

        assert_marshal_roundtrip(
            Blake2s128::new(),
            Blake2s128::new(),
            Blake2s128::new(),
            &long_msg,
            prefix_len,
            &blake2::Blake2s::<U16>::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Blake2s192::new(),
            Blake2s192::new(),
            Blake2s192::new(),
            &long_msg,
            prefix_len,
            &blake2::Blake2s::<U24>::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Blake2s256::new(),
            Blake2s256::new(),
            Blake2s256::new(),
            &long_msg,
            prefix_len,
            &blake2::Blake2s::<U32>::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Blake2s256::new_keyed(key).unwrap(),
            Blake2s256::new(),
            Blake2s256::new(),
            &long_msg,
            prefix_len,
            &ref_blake2s_keyed!(U32, 32, key, &long_msg),
        );
    }
}
