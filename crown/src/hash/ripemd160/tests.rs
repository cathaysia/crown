use super::*;

// The canonical RIPEMD-160 test set (Dobbertin, Bosselaers, Preneel), also
// matching `openssl dgst -ripemd160` output.
const VECTORS: [(&str, &str); 8] = [
    ("", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    ("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    ("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    ("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    (
        "abcdefghijklmnopqrstuvwxyz",
        "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
    ),
    (
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
    ),
    (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "b0e20b6e3116640286ed3a87a5713079b21f5189",
    ),
    (
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
    ),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn canonical_vectors() {
    for (input, expected) in VECTORS {
        assert_eq!(
            &hex(&sum_ripemd160(input.as_bytes())),
            &expected,
            "input={input:?}"
        );
    }
}

#[test]
fn million_a() {
    // One million repetitions of 'a'.
    let tag = {
        let mut h = new_ripemd160();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        h.sum()
    };
    assert_eq!(hex(&tag), "52783243c1697bdbe16d37f97f68f08325dc1528");
}

#[test]
fn streaming_matches_oneshot() {
    use ripemd::Digest;

    let data: [u8; 250] = core::array::from_fn(|i| (i * 31 + 7) as u8);
    let expected = ripemd::Ripemd160::digest(data);

    let mut h = new_ripemd160();
    h.update(&data[..11]);
    h.update(&data[11..130]);
    h.update(&data[130..]);
    assert_eq!(h.sum().as_slice(), &expected[..]);
}

#[test]
fn reset_reuses_state() {
    use ripemd::Digest;

    let mut h = new_ripemd160();
    h.update(b"abc");
    assert_eq!(h.sum().as_slice(), &ripemd::Ripemd160::digest(b"abc")[..]);

    h.reset();
    h.update(b"a");
    assert_eq!(h.sum().as_slice(), &ripemd::Ripemd160::digest(b"a")[..]);
}

#[test]
fn unified_constructors_and_default() {
    use ripemd::Digest;

    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected = ripemd::Ripemd160::digest(msg);

    let mut h = Ripemd160::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &expected[..]);

    let mut d = Ripemd160::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &expected[..]);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        let long_msg: [u8; 220] =
            core::array::from_fn(|i| (i.wrapping_mul(37).wrapping_add(11)) as u8);
        let long_expected = ripemd::Ripemd160::digest(long_msg);
        let prefix_len = 2 * CHUNK + 13;

        let mut a = Ripemd160::new();
        a.update(&long_msg[..prefix_len]);
        let needed = a.marshal_size();
        let mut buf = [0u8; 256];
        assert_eq!(
            a.marshal_into(&mut buf[..needed - 1]),
            Err(CryptoError::BufferTooSmall)
        );
        let n = a.marshal_into(&mut buf).unwrap();
        assert_eq!(n, needed);

        let mut b = Ripemd160::new();
        b.update(&[0xFFu8; 3 * CHUNK + 5]);
        b.unmarshal_binary(&buf[..n]).unwrap();

        a.update(&long_msg[prefix_len..]);
        b.update(&long_msg[prefix_len..]);
        assert_eq!(a.finalize().as_slice(), &long_expected[..]);
        assert_eq!(b.finalize().as_slice(), &long_expected[..]);

        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        let mut err_target = Ripemd160::new();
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
