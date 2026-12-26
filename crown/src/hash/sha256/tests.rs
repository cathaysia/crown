use sha2::Digest;

#[test]
fn rustcrypto_sha256_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_2560);
    for _ in 0..1000 {
        let s: usize = rng.random_range(100..1000);
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);
        let this = &super::sum256(&buf);

        let rustcrypto = sha2::Sha256::digest(&buf);

        assert_eq!(this, &rustcrypto[..]);
    }
}

/// Golden vectors generated with the vendored OpenSSL 3.5.8 CLI
/// (`printf %s <msg> | openssl dgst -sha256-192`).
#[test]
fn openssl_sha2_256_192_kat() {
    assert_eq!(
        hex::encode(super::sum256_192(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934c"
    );
    assert_eq!(
        hex::encode(super::sum256_192(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9c"
    );

    // Multi-block message, 349 bytes (> 5 SHA-256 blocks).
    let mut long: Vec<u8> = (0u8..=255).collect();
    for _ in 0..3 {
        long.extend_from_slice(b"crown-keccak-kmac-parity-vector");
    }
    assert_eq!(
        hex::encode(super::sum256_192(&long)),
        "c353d064cf350fea0e0c24445323b0268604e6d549f17653"
    );
}

#[test]
fn sha2_256_192_is_truncated_sha256() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_2561);
    for _ in 0..100 {
        let s: usize = rng.random_range(100..1000);
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);
        assert_eq!(
            super::sum256_192(&buf).as_slice(),
            &sha2::Sha256::digest(&buf)[..super::SIZE_256_192]
        );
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
    use super::{Sha224, Sha256, Sha256_192};
    use crate::core::Update;
    use crate::hash::Hash;

    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected256 = sha2::Sha256::digest(msg);
    let expected224 = sha2::Sha224::digest(msg);
    let expected192 = &expected256[..24];

    let mut h256 = Sha256::new();
    h256.update(msg);
    assert_eq!(h256.finalize().as_slice(), &expected256[..]);

    let mut d256 = Sha256::default();
    d256.update(msg);
    assert_eq!(d256.finalize().as_slice(), &expected256[..]);

    let mut h224 = Sha224::new();
    h224.update(msg);
    assert_eq!(h224.finalize().as_slice(), &expected224[..]);

    let mut d224 = Sha224::default();
    d224.update(msg);
    assert_eq!(d224.finalize().as_slice(), &expected224[..]);

    let mut h192 = Sha256_192::new();
    h192.update(msg);
    assert_eq!(h192.finalize().as_slice(), expected192);

    let mut d192 = Sha256_192::default();
    d192.update(msg);
    assert_eq!(d192.finalize().as_slice(), expected192);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        let long_msg: [u8; 220] =
            core::array::from_fn(|i| (i.wrapping_mul(37).wrapping_add(11)) as u8);
        let prefix_len = 2 * super::BLOCK_SIZE + 13;
        let long_expected256 = sha2::Sha256::digest(long_msg);
        let long_expected224 = sha2::Sha224::digest(long_msg);

        assert_marshal_roundtrip(
            Sha256::new(),
            Sha256::new(),
            Sha256::new(),
            &long_msg,
            prefix_len,
            &long_expected256[..],
        );
        assert_marshal_roundtrip(
            Sha224::new(),
            Sha224::new(),
            Sha224::new(),
            &long_msg,
            prefix_len,
            &long_expected224[..],
        );
        assert_marshal_roundtrip(
            Sha256_192::new(),
            Sha256_192::new(),
            Sha256_192::new(),
            &long_msg,
            prefix_len,
            &long_expected256[..24],
        );

        // Cross-variant magic must be rejected.
        let mut h = Sha256::new();
        h.update(&long_msg[..prefix_len]);
        let mut buf = [0u8; 256];
        let n = h.marshal_into(&mut buf).unwrap();
        let mut wrong_variant = Sha224::new();
        assert_eq!(
            wrong_variant.unmarshal_binary(&buf[..n]),
            Err(CryptoError::InvalidHashIdentifier)
        );
    }
}
