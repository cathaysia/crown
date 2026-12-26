use super::*;

#[test]
fn test_md2() {
    let testcase = [
        ("", "8350e5a3e24c153df2275c9f80692773"),
        ("cc", "ae8444c84312bb77de47698c3e9209e5"),
        (
            "cd95aba1922f9ed8c30319b48826d564dd83049e2f62018a",
            "1fd50054c8f1d5d85c3e2650233da2a3",
        ),
        (
            "4645c73b3c341583742382d3",
            "4a359a8d58afd6ec93c45274ee8b3e1b",
        ),
    ];

    for (source, s) in testcase {
        let md2 = sum_md2(&hex::decode(source).unwrap());
        assert_eq!(
            &md2,
            hex::decode(s).unwrap().as_slice(),
            "{source} test failed."
        );
    }
}

#[test]
fn unified_constructors_and_default() {
    // RFC 1319 Section B.5 standard MD2 test vectors.
    let msg = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let expected = [
        0xda, 0x33, 0xde, 0xf2, 0xa4, 0x2d, 0xf1, 0x39, 0x75, 0x35, 0x28, 0x46, 0xc3, 0x03, 0x38,
        0xcd,
    ];

    let mut h = Md2::new();
    h.update(msg);
    assert_eq!(h.finalize(), expected);

    let mut d = Md2::default();
    d.update(msg);
    assert_eq!(d.finalize(), expected);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        // RFC 1319 Section B.5 80-byte vector ("1234567890" * 8).
        let long_msg =
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890";
        let long_expected = [
            0xd5, 0x97, 0x6f, 0x79, 0xd8, 0x3d, 0x3a, 0x0d, 0xc9, 0x80, 0x6c, 0x3c, 0x66, 0xf3,
            0xef, 0xd8,
        ];
        let prefix_len = 2 * Md2::BLOCK_SIZE + 13;

        let mut a = Md2::new();
        a.update(&long_msg[..prefix_len]);
        let needed = a.marshal_size();
        let mut buf = [0u8; 128];
        assert_eq!(
            a.marshal_into(&mut buf[..needed - 1]),
            Err(CryptoError::BufferTooSmall)
        );
        let n = a.marshal_into(&mut buf).unwrap();
        assert_eq!(n, needed);

        let mut b = Md2::new();
        b.update(&[0xFFu8; 3 * Md2::BLOCK_SIZE + 5]);
        b.unmarshal_binary(&buf[..n]).unwrap();

        a.update(&long_msg[prefix_len..]);
        b.update(&long_msg[prefix_len..]);
        assert_eq!(a.finalize(), long_expected);
        assert_eq!(b.finalize(), long_expected);

        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        let mut err_target = Md2::new();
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
