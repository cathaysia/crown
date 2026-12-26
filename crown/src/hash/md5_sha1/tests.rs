use sha1::Digest;

use super::*;

fn reference_md5_sha1(data: &[u8]) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[..16].copy_from_slice(&md5::compute(data).0);
    out[16..].copy_from_slice(&sha1::Sha1::digest(data));
    out
}

#[test]
fn empty() {
    assert_eq!(
        sum_md5_sha1(b""),
        [
            // MD5("")
            0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
            0x42, 0x7e, // SHA1("")
            0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
            0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
        ]
    );
}

#[test]
fn abc() {
    assert_eq!(
        sum_md5_sha1(b"abc"),
        [
            // MD5("abc")
            0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
            0x7f, 0x72, // SHA1("abc")
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ]
    );
}

#[test]
fn streaming_matches_oneshot() {
    let data: [u8; 200] = core::array::from_fn(|i| (i * 7 + 3) as u8);
    let expected = reference_md5_sha1(&data);

    let mut h = new_md5_sha1();
    h.update(&data[..13]);
    h.update(&data[13..97]);
    h.update(&data[97..]);
    assert_eq!(h.sum(), expected);
}

#[test]
fn reset_reuses_state() {
    let mut h = new_md5_sha1();
    h.update(b"abc");
    assert_eq!(h.sum(), reference_md5_sha1(b"abc"));

    h.reset();
    h.update(b"");
    assert_eq!(h.sum(), reference_md5_sha1(b""));
}

#[test]
fn unified_constructors_and_default() {
    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected = reference_md5_sha1(msg);

    let mut h = Md5Sha1::new();
    h.update(msg);
    assert_eq!(h.finalize(), expected);

    let mut d = Md5Sha1::default();
    d.update(msg);
    assert_eq!(d.finalize(), expected);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        let long_msg: [u8; 220] =
            core::array::from_fn(|i| (i.wrapping_mul(19).wrapping_add(5)) as u8);
        let long_expected = reference_md5_sha1(&long_msg);
        let prefix_len = 2 * BLOCK_SIZE + 13;

        let mut a = Md5Sha1::new();
        a.update(&long_msg[..prefix_len]);
        let needed = a.marshal_size();
        let mut buf = [0u8; 512];
        assert_eq!(
            a.marshal_into(&mut buf[..needed - 1]),
            Err(CryptoError::BufferTooSmall)
        );
        let n = a.marshal_into(&mut buf).unwrap();
        assert_eq!(n, needed);

        let mut b = Md5Sha1::new();
        b.update(&[0xFFu8; 3 * BLOCK_SIZE + 5]);
        b.unmarshal_binary(&buf[..n]).unwrap();

        a.update(&long_msg[prefix_len..]);
        b.update(&long_msg[prefix_len..]);
        assert_eq!(a.finalize(), long_expected);
        assert_eq!(b.finalize(), long_expected);

        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        let mut err_target = Md5Sha1::new();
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
