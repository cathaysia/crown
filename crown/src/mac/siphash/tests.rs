use super::*;
use crate::core::Update;
use crate::error::CryptoError;

/// The canonical SipHash reference vector set (Aumasson/Bernstein):
/// key = 000102...0f, inputs are 00.., 00 01, ... (0 to 14 bytes).
/// Reference values produced by OpenSSL 3.5.8 `openssl mac SIPHASH`.
const KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

const VEC8: [&str; 15] = [
    "310e0edd47db6f72",
    "fd67dc93c539f874",
    "5a4fa9d909806c0d",
    "2d7efbd796666785",
    "b7877127e09427cf",
    "8da699cd64557618",
    "cee3fe586e46c9cb",
    "37d1018bf50002ab",
    "6224939a79f5f593",
    "b0e4a90bdf82009e",
    "f3b9dd94c5bb5d7a",
    "a7ad6b22462fb3f4",
    "fbe50e86bc8f1e75",
    "903d84c02756ea14",
    "eef27a8e90ca23f7",
];

const VEC16: [&str; 15] = [
    "a3817f04ba25a8e66df67214c7550293",
    "da87c1d86b99af44347659119b22fc45",
    "8177228da4a45dc7fca38bdef60affe4",
    "9c70b60c5267a94e5f33b6b02985ed51",
    "f88164c12d9c8faf7d0f6e7c7bcd5579",
    "1368875980776f8854527a07690e9627",
    "14eeca338b208613485ea0308fd7a15e",
    "a1f1ebbed8dbc153c0b84aa61ff08239",
    "3b62a9ba6258f5610f83e264f31497b4",
    "264499060ad9baabc47f8b02bb6d71ed",
    "00110dc378146956c95447d3f3d0fbba",
    "0151c568386b6677a2b4dc6f81e5dc18",
    "d626b266905ef35882634df68532c125",
    "9869e247e9c08b10d029934fc4b952f7",
    "31fcefac66d7de9c7ec7485fe4494902",
];

fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    let mut out = [0u8; N];
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn reference_vectors_64bit() {
    let msg_buf: [u8; 15] = core::array::from_fn(|i| i as u8);
    for (i, expected) in VEC8.iter().enumerate() {
        let msg = &msg_buf[..i];
        let expected_bytes: [u8; 8] = hex_to_bytes(expected);
        let tag = sum(msg, &KEY);
        assert_eq!(tag, expected_bytes, "SipHash len={i}");

        // Streaming must match the one-shot result.
        let mut h = SipHash::new(&KEY, TAG_SIZE).unwrap();
        assert_eq!(h.tag_size(), TAG_SIZE);
        for chunk in msg.chunks(3) {
            h.update(chunk);
        }
        assert_eq!(h.verify(&expected_bytes), Ok(()), "streaming len={i}");
    }
}

#[test]
fn reference_vectors_128bit() {
    let msg_buf: [u8; 15] = core::array::from_fn(|i| i as u8);
    for (i, expected) in VEC16.iter().enumerate() {
        let msg = &msg_buf[..i];
        let expected_bytes: [u8; 16] = hex_to_bytes(expected);
        let tag = sum128(msg, &KEY);
        assert_eq!(tag, expected_bytes, "SipHash-128 len={i}");

        let mut h = SipHash::new(&KEY, TAG_SIZE_128).unwrap();
        assert_eq!(h.tag_size(), TAG_SIZE_128);
        for chunk in msg.chunks(5) {
            h.update(chunk);
        }
        assert_eq!(h.verify(&expected_bytes), Ok(()), "streaming 128 len={i}");
    }
}

#[test]
fn invalid_output_size_rejected() {
    assert_eq!(
        SipHash::new(&KEY, 12).err(),
        Some(CryptoError::InvalidLength)
    );
    assert_eq!(
        SipHash::new(&KEY, 0).err(),
        Some(CryptoError::InvalidLength)
    );
}

#[test]
fn finalize_into_and_buffer_too_small() {
    let msg = b"siphash finalize_into test";

    // 64-bit variant: exact buffer succeeds, short buffer fails.
    let expected8 = sum(msg, &KEY);
    let mut h8 = SipHash::new(&KEY, TAG_SIZE).unwrap();
    h8.update(msg);
    let mut out8 = [0u8; TAG_SIZE];
    assert_eq!(h8.finalize_into(&mut out8), Ok(TAG_SIZE));
    assert_eq!(out8, expected8);

    let mut h8_short = SipHash::new(&KEY, TAG_SIZE).unwrap();
    h8_short.update(msg);
    let mut too_small8 = [0u8; TAG_SIZE - 1];
    assert_eq!(
        h8_short.finalize_into(&mut too_small8),
        Err(CryptoError::BufferTooSmall)
    );

    // 128-bit variant: exact buffer succeeds, 8-byte buffer fails.
    let expected16 = sum128(msg, &KEY);
    let mut h16 = SipHash::new(&KEY, TAG_SIZE_128).unwrap();
    h16.update(msg);
    let mut out16 = [0u8; TAG_SIZE_128];
    assert_eq!(h16.finalize_into(&mut out16), Ok(TAG_SIZE_128));
    assert_eq!(out16, expected16);

    let mut h16_short = SipHash::new(&KEY, TAG_SIZE_128).unwrap();
    h16_short.update(msg);
    let mut too_small16 = [0u8; TAG_SIZE];
    assert_eq!(
        h16_short.finalize_into(&mut too_small16),
        Err(CryptoError::BufferTooSmall)
    );

    #[cfg(feature = "alloc")]
    {
        let mut hv8 = SipHash::new(&KEY, TAG_SIZE).unwrap();
        hv8.update(msg);
        assert_eq!(hv8.finalize_vec().as_slice(), &expected8);

        let mut hv16 = SipHash::new(&KEY, TAG_SIZE_128).unwrap();
        hv16.update(msg);
        assert_eq!(hv16.finalize_vec().as_slice(), &expected16);
    }
}

#[test]
fn verify_rejects_mismatch_and_wrong_length() {
    let msg = b"authenticate me";
    let expected8 = sum(msg, &KEY);
    let expected16 = sum128(msg, &KEY);

    let mut flipped8 = expected8;
    flipped8[0] ^= 1;
    let mut h = SipHash::new(&KEY, TAG_SIZE).unwrap();
    h.update(msg);
    assert_eq!(h.verify(&flipped8), Err(CryptoError::AuthenticationFailed));

    // Passing a 16-byte tag to an 8-byte SipHash must fail.
    let mut h_long = SipHash::new(&KEY, TAG_SIZE).unwrap();
    h_long.update(msg);
    assert_eq!(
        h_long.verify(&expected16),
        Err(CryptoError::AuthenticationFailed)
    );

    // Passing an 8-byte tag to a 16-byte SipHash must fail.
    let mut h_short = SipHash::new(&KEY, TAG_SIZE_128).unwrap();
    h_short.update(msg);
    assert_eq!(
        h_short.verify(&expected8),
        Err(CryptoError::AuthenticationFailed)
    );
}
