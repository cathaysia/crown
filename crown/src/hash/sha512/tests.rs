use sha2::Digest;

#[test]
fn rustcrypto_sha256_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_5120);
    for _ in 0..1000 {
        let s: usize = rng.random_range(100..1000);
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);
        let this = &super::sum512(&buf);

        let rustcrypto = sha2::Sha512::digest(&buf);

        assert_eq!(this, &rustcrypto[..]);
    }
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
    H: crate::hash::Hash<N> + crate::mac::hmac::Marshalable,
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

    let dirty = [0xFFu8; 3 * super::CHUNK + 5];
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
    use super::{Sha384, Sha512, Sha512_224, Sha512_256};
    use crate::core::Update;
    use crate::hash::Hash;

    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected512 = sha2::Sha512::digest(msg);
    let expected384 = sha2::Sha384::digest(msg);
    let expected224 = sha2::Sha512_224::digest(msg);
    let expected256 = sha2::Sha512_256::digest(msg);

    let mut h512 = Sha512::new();
    h512.update(msg);
    assert_eq!(h512.finalize().as_slice(), &expected512[..]);

    let mut d512 = Sha512::default();
    d512.update(msg);
    assert_eq!(d512.finalize().as_slice(), &expected512[..]);

    let mut h384 = Sha384::new();
    h384.update(msg);
    assert_eq!(h384.finalize().as_slice(), &expected384[..]);

    let mut d384 = Sha384::default();
    d384.update(msg);
    assert_eq!(d384.finalize().as_slice(), &expected384[..]);

    let mut h224 = Sha512_224::new();
    h224.update(msg);
    assert_eq!(h224.finalize().as_slice(), &expected224[..]);

    let mut d224 = Sha512_224::default();
    d224.update(msg);
    assert_eq!(d224.finalize().as_slice(), &expected224[..]);

    let mut h256 = Sha512_256::new();
    h256.update(msg);
    assert_eq!(h256.finalize().as_slice(), &expected256[..]);

    let mut d256 = Sha512_256::default();
    d256.update(msg);
    assert_eq!(d256.finalize().as_slice(), &expected256[..]);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        let long_msg: [u8; 420] =
            core::array::from_fn(|i| (i.wrapping_mul(41).wrapping_add(17)) as u8);
        let prefix_len = 2 * super::CHUNK + 13;

        assert_marshal_roundtrip(
            Sha512::new(),
            Sha512::new(),
            Sha512::new(),
            &long_msg,
            prefix_len,
            &sha2::Sha512::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Sha384::new(),
            Sha384::new(),
            Sha384::new(),
            &long_msg,
            prefix_len,
            &sha2::Sha384::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Sha512_224::new(),
            Sha512_224::new(),
            Sha512_224::new(),
            &long_msg,
            prefix_len,
            &sha2::Sha512_224::digest(long_msg)[..],
        );
        assert_marshal_roundtrip(
            Sha512_256::new(),
            Sha512_256::new(),
            Sha512_256::new(),
            &long_msg,
            prefix_len,
            &sha2::Sha512_256::digest(long_msg)[..],
        );

        // Cross-variant magic must be rejected.
        let mut h = Sha512::new();
        h.update(&long_msg[..prefix_len]);
        let mut buf = [0u8; 256];
        let n = h.marshal_into(&mut buf).unwrap();
        let mut wrong_variant = Sha384::new();
        assert_eq!(
            wrong_variant.unmarshal_binary(&buf[..n]),
            Err(CryptoError::InvalidHashIdentifier)
        );
    }
}
