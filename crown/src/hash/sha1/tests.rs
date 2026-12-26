use digest::Digest;

use super::*;

#[test]
fn test_example() {
    let mut h = super::new();
    h.update(b"His money is twice tainted:");
    h.update(b" 'taint yours and 'taint mine.");
    assert_eq!(
        h.sum(),
        [
            0x59, 0x7f, 0x6a, 0x54, 0x00, 0x10, 0xf9, 0x4c, 0x15, 0xd7, 0x18, 0x06, 0xa9, 0x9a,
            0x2c, 0x87, 0x10, 0xe7, 0x47, 0xbd,
        ]
    );
}

#[test]
fn rustcrypto_sha1_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_5A10);
    for _ in 0..1000 {
        let s: usize = rng.random_range(100..1000);
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);
        let this = &super::sum(&buf);

        let rustcrypto = sha1::Sha1::digest(&buf);

        assert_eq!(this, &rustcrypto[..]);
    }
}

#[test]
fn unified_constructors_and_default() {
    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected = sha1::Sha1::digest(msg);

    let mut h = Sha1::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &expected[..]);

    let mut d = Sha1::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &expected[..]);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        let long_msg: [u8; 220] =
            core::array::from_fn(|i| (i.wrapping_mul(47).wrapping_add(13)) as u8);
        let long_expected = sha1::Sha1::digest(long_msg);
        let prefix_len = 2 * Sha1::BLOCK_SIZE + 13;

        let mut a = Sha1::new();
        a.update(&long_msg[..prefix_len]);
        let needed = a.marshal_size();
        let mut buf = [0u8; 256];
        assert_eq!(
            a.marshal_into(&mut buf[..needed - 1]),
            Err(CryptoError::BufferTooSmall)
        );
        let n = a.marshal_into(&mut buf).unwrap();
        assert_eq!(n, needed);

        let mut b = Sha1::new();
        b.update(&[0xFFu8; 3 * Sha1::BLOCK_SIZE + 5]);
        b.unmarshal_binary(&buf[..n]).unwrap();

        a.update(&long_msg[prefix_len..]);
        b.update(&long_msg[prefix_len..]);
        assert_eq!(a.finalize().as_slice(), &long_expected[..]);
        assert_eq!(b.finalize().as_slice(), &long_expected[..]);

        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        let mut err_target = Sha1::new();
        assert_eq!(
            err_target.unmarshal_binary(&bad_magic[..n]),
            Err(CryptoError::InvalidHashIdentifier)
        );
        assert_eq!(
            err_target.unmarshal_binary(&buf[..n - 1]),
            Err(CryptoError::InvalidHashState)
        );
    }
}
