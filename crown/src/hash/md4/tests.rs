use md4::Digest;

use super::sum_md4;

#[test]
fn rustcrypto_md4_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_0D40);
    for _ in 0..1000 {
        let s: usize = rng.random_range(100..1000);
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);
        let this = sum_md4(&buf);
        let rustcrypto = md4::Md4::digest(&buf);

        assert_eq!(this.as_slice(), &rustcrypto[..]);
    }
}

#[test]
fn unified_constructors_and_default() {
    use super::Md4;
    use crate::core::Update;
    use crate::hash::Hash;

    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected = md4::Md4::digest(msg);

    let mut h = Md4::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &expected[..]);

    let mut d = Md4::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &expected[..]);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::hash::HashUser;
        use crate::mac::hmac::Marshalable;

        let long_msg: [u8; 220] =
            core::array::from_fn(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8);
        let long_expected = md4::Md4::digest(long_msg);

        let mut a = Md4::new();
        let block_size = a.block_size();
        let prefix_len = 2 * block_size + 13;
        a.update(&long_msg[..prefix_len]);

        let needed = a.marshal_size();
        let mut buf = [0u8; 128];
        assert_eq!(
            a.marshal_into(&mut buf[..needed - 1]),
            Err(CryptoError::BufferTooSmall)
        );
        let n = a.marshal_into(&mut buf).unwrap();
        assert_eq!(n, needed);

        let mut b = Md4::new();
        b.update(&[0xFFu8; 3 * 64 + 5]);
        b.unmarshal_binary(&buf[..n]).unwrap();

        a.update(&long_msg[prefix_len..]);
        b.update(&long_msg[prefix_len..]);
        assert_eq!(a.finalize().as_slice(), &long_expected[..]);
        assert_eq!(b.finalize().as_slice(), &long_expected[..]);

        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        let mut err_target = Md4::new();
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
