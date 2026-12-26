use super::*;

// OpenSSL test/recipes/30-test_evp_data/evpmd_mdc2.txt and test/mdc2test.c.
const OPENSSL_INPUT: &[u8] = b"Now is the time for all ";
const OPENSSL_PAD1_KAT: [u8; 16] = [
    0x42, 0xe5, 0x0c, 0xd2, 0x24, 0xba, 0xce, 0xba, 0x76, 0x0b, 0xdd, 0x2b, 0xd4, 0x09, 0x28, 0x1a,
];
const OPENSSL_PAD2_KAT: [u8; 16] = [
    0x2e, 0x46, 0x79, 0xb5, 0xad, 0xd9, 0xca, 0x75, 0x35, 0xd8, 0x7a, 0xfe, 0xab, 0x33, 0xbe, 0xe2,
];

#[test]
fn openssl_pad1() {
    let mut h = new_mdc2();
    h.update(OPENSSL_INPUT);
    assert_eq!(h.sum(), OPENSSL_PAD1_KAT);
}

#[test]
fn openssl_pad2() {
    let mut h = Mdc2::new_with_pad(PAD_2).unwrap();
    h.update(OPENSSL_INPUT);
    assert_eq!(h.sum(), OPENSSL_PAD2_KAT);
}

#[test]
fn empty_input() {
    // Without any block processed the digest is the bare init state
    // (0x52*8 || 0x25*8) — the classic MDC-2 empty-input vector.
    assert_eq!(
        sum_mdc2(b""),
        [
            0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25,
            0x25, 0x25,
        ]
    );
}

#[test]
fn streaming_matches_oneshot() {
    let data: alloc::vec::Vec<u8> = (0..64u32).map(|i| (i * 13 + 5) as u8).collect();
    let expected = sum_mdc2(&data);

    let mut h = new_mdc2();
    h.update(&data[..5]);
    h.update(&data[5..19]);
    h.update(&data[19..]);
    assert_eq!(h.sum(), expected);

    // Same for the alternate padding.
    let mut h2 = Mdc2::new_with_pad(PAD_2).unwrap();
    h2.update(&data[..7]);
    h2.update(&data[7..]);
    let mut expected2 = Mdc2::new_with_pad(PAD_2).unwrap();
    expected2.update(&data);
    assert_eq!(h2.sum(), expected2.sum());
}

#[test]
fn reset_reuses_state() {
    let mut h = new_mdc2();
    h.update(OPENSSL_INPUT);
    assert_eq!(h.sum(), OPENSSL_PAD1_KAT);

    h.reset();
    h.update(OPENSSL_INPUT);
    assert_eq!(h.sum(), OPENSSL_PAD1_KAT);
}

#[test]
fn invalid_pad_rejected() {
    assert!(Mdc2::new_with_pad(0).is_err());
    assert!(Mdc2::new_with_pad(3).is_err());
}

#[test]
fn unified_constructors_and_default() {
    let mut h = Mdc2::new();
    h.update(OPENSSL_INPUT);
    assert_eq!(h.finalize(), OPENSSL_PAD1_KAT);

    let mut d = Mdc2::default();
    d.update(OPENSSL_INPUT);
    assert_eq!(d.finalize(), OPENSSL_PAD1_KAT);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        // MDC-2 block size is 8 bytes; 19 > 2 * 8 and 19 % 8 == 3 != 0,
        // leaving a 5-byte suffix in the 24-byte OpenSSL KAT input.
        let prefix_len = 2 * CHUNK + 3;

        for (mut a, expected) in [
            (Mdc2::new(), OPENSSL_PAD1_KAT),
            (Mdc2::new_with_pad(PAD_2).unwrap(), OPENSSL_PAD2_KAT),
        ] {
            a.update(&OPENSSL_INPUT[..prefix_len]);
            let needed = a.marshal_size();
            let mut buf = [0u8; 128];
            assert_eq!(
                a.marshal_into(&mut buf[..needed - 1]),
                Err(CryptoError::BufferTooSmall)
            );
            let n = a.marshal_into(&mut buf).unwrap();
            assert_eq!(n, needed);

            let mut b = Mdc2::new();
            b.update(&[0xFFu8; 3 * CHUNK + 5]);
            b.unmarshal_binary(&buf[..n]).unwrap();

            a.update(&OPENSSL_INPUT[prefix_len..]);
            b.update(&OPENSSL_INPUT[prefix_len..]);
            assert_eq!(a.finalize(), expected);
            assert_eq!(b.finalize(), expected);

            let mut bad_magic = buf;
            bad_magic[0] ^= 0xFF;
            let mut err_target = Mdc2::new();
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
}
