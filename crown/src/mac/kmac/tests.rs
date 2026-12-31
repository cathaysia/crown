use super::*;
use crate::error::CryptoError;

fn sample_key() -> alloc::vec::Vec<u8> {
    (0x40u8..0x60).collect()
}

fn hex_to_bytes(s: &str) -> alloc::vec::Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// Reference values validated against the NIST SP 800-185 sample PDFs and
// OpenSSL 3.5.8 `openssl mac KMAC128/KMAC256`.
#[test]
fn sp800_185_sample_1_kmac128() {
    // KMAC128(K, 00010203, 256, S="") — NIST sample #1.
    let mut mac = Kmac128::new(&sample_key(), b"").unwrap();
    mac.update(&[0x00, 0x01, 0x02, 0x03]);
    let mut tag = [0u8; 32];
    mac.finalize_into(&mut tag);
    assert_eq!(
        &tag,
        &hex_to_bytes("E5780B0D3EA6F7D3A429C5706AA43A00FADBD7D49628839E3187243F456EE14E")[..]
    );
}

#[test]
fn sp800_185_sample_2_kmac128_empty() {
    // KMAC128(K, "", 256, S="").
    let mac = Kmac128::new(&sample_key(), b"").unwrap();
    let tag: [u8; 32] = mac.finalize_array();
    assert_eq!(
        &tag,
        &hex_to_bytes("58E8A99428D57617AA5CAEAE1DE3DB108AF411286E64A00A6E1F308C3FE9557C")[..]
    );
}

#[test]
fn sp800_185_sample_3_kmac128_custom() {
    // KMAC128(K, 00010203, 256, S="My Tagged Application").
    let s = b"My Tagged Application";
    let mut mac = Kmac128::new(&sample_key(), s).unwrap();
    mac.update(&[0x00, 0x01, 0x02, 0x03]);
    let tag = mac.finalize_vec(32);
    assert_eq!(
        &tag,
        &hex_to_bytes("3B1FBA963CD8B0B59E8C1A6D71888B7143651AF8BA0A7070C0979E2811324AA5")[..]
    );
}

#[test]
fn sp800_185_sample_4_kmac256_custom() {
    // KMAC256(K, 00010203, 512, S="My Tagged Application").
    let s = b"My Tagged Application";
    let mut mac = Kmac256::new(&sample_key(), s).unwrap();
    mac.update(&[0x00, 0x01, 0x02, 0x03]);
    let mut tag = [0u8; 64];
    mac.finalize_into(&mut tag);
    assert_eq!(
        &tag,
        &hex_to_bytes(
            "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7\
             F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"
        )[..]
    );
}

#[test]
fn sp800_185_sample_5_kmac256_empty() {
    // KMAC256(K, "", 512, S="").
    let mac = Kmac256::new(&sample_key(), b"").unwrap();
    let tag: [u8; 64] = mac.finalize_array();
    assert_eq!(
        &tag,
        &hex_to_bytes(
            "2387AADC639D5214F0A794D88D613A2E43AD8261CC09BE3AB328A3C72A0881D3\
             B550E8AA41D50B723CDD463509FDABF8F7A60FF737245C6E35A3820EE7530CD2"
        )[..]
    );
}

#[test]
fn streaming_matches_oneshot() {
    let msg: alloc::vec::Vec<u8> = (0..200u8).collect();

    let mut one = Kmac128::new(&sample_key(), b"").unwrap();
    one.update(&msg);
    let expected: [u8; 32] = one.finalize_array();

    let mut stream = Kmac128::new(&sample_key(), b"").unwrap();
    for chunk in msg.chunks(17) {
        stream.update(chunk);
    }
    assert_eq!(stream.verify(&expected), Ok(()));

    let mut one256 = Kmac256::new(&sample_key(), b"ctx").unwrap();
    one256.update(&msg);
    let expected256 = one256.finalize_vec(48);

    let mut stream256 = Kmac256::new(&sample_key(), b"ctx").unwrap();
    for chunk in msg.chunks(19) {
        stream256.update(chunk);
    }
    assert_eq!(stream256.verify(&expected256), Ok(()));
}

#[test]
fn xof128_absorbs_right_encode_zero() {
    // KMAC128_XOF(K, 00010203, S="My Tagged Application") — arbitrary output
    // without right_encode(L).
    let s = b"My Tagged Application";
    let mut mac = Kmac128::new(&sample_key(), s).unwrap();
    mac.update(&[0x00, 0x01, 0x02, 0x03]);
    let mut out = [0u8; 64];
    mac.finalize_xof().squeeze(&mut out);
    assert_eq!(
        &out,
        &hex_to_bytes(
            "31A44527B4ED9F5C6101D11DE6D26F0620AA5C341DEF41299657FE9DF1A3B16C\
             FFCB48C7620CCD67D1C83224186892CEF2F2A99278D5CFDDE10E48BDC89718C2"
        )[..]
    );

    let mut fixed = Kmac128::new(&sample_key(), s).unwrap();
    fixed.update(&[0x00, 0x01, 0x02, 0x03]);
    let fixed_tag: [u8; 64] = fixed.finalize_array();
    assert_ne!(out, fixed_tag);
}

#[test]
fn xof256_absorbs_right_encode_zero() {
    // KMAC256 XOF(K, 00010203, S="My Tagged Application") — arbitrary output
    // without right_encode(L). Cross-checked against OpenSSL `keccak-kmac-256`.
    let key = sample_key();
    let msg = [0x00, 0x01, 0x02, 0x03];
    let s = b"My Tagged Application";
    let expected_kat = hex_to_bytes(
        "1755133F1534752AAD0748F2C706FB5C784512CAB835CD15676B16C0C6647FA9\
         6FAA7AF634A0BF8FF6DF39374FA00FAD9A39E322A7C92065A64EB1FB0801EB2B",
    );

    let mut mac = Kmac256::new(&key, s).unwrap();
    mac.update(&msg);
    let mut oneshot = [0u8; 64];
    mac.finalize_xof().squeeze(&mut oneshot);
    assert_eq!(&oneshot[..], &expected_kat[..]);

    // Streaming absorb + streaming squeeze must match the one-shot XOF output.
    let mut streamed_mac = Kmac256::new(&key, s).unwrap();
    for &b in &msg {
        streamed_mac.update(&[b]);
    }
    let mut reader = streamed_mac.finalize_xof();
    let mut streamed = [0u8; 64];
    reader.squeeze(&mut streamed[..13]);
    reader.squeeze(&mut []);
    reader.squeeze(&mut streamed[13..41]);
    reader.squeeze(&mut streamed[41..]);
    assert_eq!(streamed, oneshot);

    // Multi-rate squeeze (> 136-byte cSHAKE256 rate) matches one-shot squeeze.
    let mut oneshot_long_mac = Kmac256::new(&key, s).unwrap();
    oneshot_long_mac.update(&msg);
    let mut oneshot_long = [0u8; 200];
    oneshot_long_mac.finalize_xof().squeeze(&mut oneshot_long);

    let mut stream_long_mac = Kmac256::new(&key, s).unwrap();
    stream_long_mac.update(&msg);
    let mut long_reader = stream_long_mac.finalize_xof();
    let mut stream_long = [0u8; 200];
    long_reader.squeeze(&mut stream_long[..17]);
    long_reader.squeeze(&mut stream_long[17..136]);
    long_reader.squeeze(&mut stream_long[136..]);
    assert_eq!(stream_long, oneshot_long);
    assert_eq!(&oneshot_long[..64], &expected_kat[..]);

    // right_encode(0) differs from right_encode(512), so XOF != fixed 64-byte KMAC.
    let mut fixed = Kmac256::new(&key, s).unwrap();
    fixed.update(&msg);
    let fixed_tag: [u8; 64] = fixed.finalize_array();
    assert_ne!(oneshot, fixed_tag);
}

#[test]
fn wrong_tag_fails() {
    let key = sample_key();
    let mut wrong_key = key.clone();
    wrong_key[0] ^= 1;
    let msg = b"abc";
    let custom = b"My Tagged Application";

    // KMAC128
    let mut mac128 = Kmac128::new(&key, custom).unwrap();
    mac128.update(msg);
    let tag128: [u8; 32] = mac128.finalize_array();

    let verify128 = |k: &[u8], s: &[u8], expected: &[u8]| {
        let mut m = Kmac128::new(k, s).unwrap();
        m.update(msg);
        m.verify(expected)
    };

    assert_eq!(verify128(&key, custom, &tag128), Ok(()));

    let mut flipped128 = tag128;
    flipped128[0] ^= 1;
    assert_eq!(
        verify128(&key, custom, &flipped128),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify128(&key, custom, &[]),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify128(&key, custom, &tag128[..31]),
        Err(CryptoError::AuthenticationFailed)
    );
    let mut overlong128 = tag128.to_vec();
    overlong128.push(0);
    assert_eq!(
        verify128(&key, custom, &overlong128),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify128(&wrong_key, custom, &tag128),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify128(&key, b"Other Application", &tag128),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify128(&key, b"", &tag128),
        Err(CryptoError::AuthenticationFailed)
    );

    // KMAC256
    let mut mac256 = Kmac256::new(&key, custom).unwrap();
    mac256.update(msg);
    let tag256: [u8; 64] = mac256.finalize_array();

    let verify256 = |k: &[u8], s: &[u8], expected: &[u8]| {
        let mut m = Kmac256::new(k, s).unwrap();
        m.update(msg);
        m.verify(expected)
    };

    assert_eq!(verify256(&key, custom, &tag256), Ok(()));

    let mut flipped256 = tag256;
    flipped256[63] ^= 1;
    assert_eq!(
        verify256(&key, custom, &flipped256),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify256(&key, custom, &[]),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify256(&key, custom, &tag256[..63]),
        Err(CryptoError::AuthenticationFailed)
    );
    let mut overlong256 = tag256.to_vec();
    overlong256.push(0);
    assert_eq!(
        verify256(&key, custom, &overlong256),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify256(&wrong_key, custom, &tag256),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify256(&key, b"Other Application", &tag256),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify256(&key, b"", &tag256),
        Err(CryptoError::AuthenticationFailed)
    );
}
