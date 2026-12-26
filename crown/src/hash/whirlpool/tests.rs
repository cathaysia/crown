use super::*;

// ISO/IEC 10118-3 Whirlpool test vector set (the final Whirlpool version),
// as used by OpenSSL test/recipes/30-test_evp_data/evpmd_whirlpool.txt.
const VECTORS: [(&str, &str); 7] = [
    (
        "",
        "19FA61D75522A4669B44E39C1D2E1726C530232130D407F89AFEE0964997F7A73\
         E83BE698B288FEBCF88E3E03C4F0757EA8964E59B63D93708B138CC42A66EB3",
    ),
    (
        "a",
        "8ACA2602792AEC6F11A67206531FB7D7F0DFF59413145E6973C45001D0087B42D\
         11BC645413AEFF63A42391A39145A591A92200D560195E53B478584FDAE231A",
    ),
    (
        "abc",
        "4E2448A4C6F486BB16B6562C73B4020BF3043E3A731BCE721AE1B303D97E6D4C7\
         181EEBDB6C57E277D0E34957114CBD6C797FC9D95D8B582D225292076D4EEF5",
    ),
    (
        "message digest",
        "378C84A4126E2DC6E56DCC7458377AAC838D00032230F53CE1F5700C0FFB4D3B8\
         421557659EF55C106B4B52AC5A4AAA692ED920052838F3362E86DBD37A8903E",
    ),
    (
        "abcdefghijklmnopqrstuvwxyz",
        "F1D754662636FFE92C82EBB9212A484A8D38631EAD4238F5442EE13B8054E41B0\
         8BF2A9251C30B6A0B8AAE86177AB4A6F68F673E7207865D5D9819A3DBA4EB3B",
    ),
    (
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "526B2394D85683E24B29ACD0FD37F7D5027F61366A1407262DC2A6A345D9E240\
         C017C1833DB1E6DB6A46BD444B0C69520C856E7C6E9C366D150A7DA3AEB160D1",
    ),
    (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "DC37E008CF9EE69BF11F00ED9ABA26901DD7C28CDEC066CC6AF42E40F82F3A1E0\
         8EBA26629129D8FB7CB57211B9281A65517CC879D7B962142C65F5A7AF01467",
    ),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn iso_10118_3_vectors() {
    for (input, expected) in VECTORS {
        assert_eq!(
            &hex(&sum_whirlpool(input.as_bytes())).to_uppercase(),
            &expected.replace('\n', ""),
            "input={input:?}"
        );
    }
}

#[test]
fn eight_block_message() {
    // 80-byte message "1234567890" * 8.
    let input = "1234567890".repeat(8);
    let tag = sum_whirlpool(input.as_bytes());
    assert_eq!(
        &hex(&tag).to_uppercase(),
        "466EF18BABB0154D25B9D38A6414F5C08784372BCCB204D6549C4AFADB6014294\
         D5BD8DF2A6C44E538CD047B2681A51A2C60481E88C5A20B2C2A80CF3A9A083B"
    );
}

#[test]
fn million_a() {
    let tag = {
        let mut h = new_whirlpool();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        h.sum()
    };
    assert_eq!(
        &hex(&tag).to_uppercase(),
        "0C99005BEB57EFF50A7CF005560DDF5D29057FD86B20BFD62DECA0F1CCEA4AF51\
         FC15490EDDC47AF32BB2B66C34FF9AD8C6008AD677F77126953B226E4ED8B01"
    );
}

#[test]
fn streaming_matches_oneshot() {
    use whirlpool::Digest;

    let data: [u8; 250] = core::array::from_fn(|i| (i * 37 + 11) as u8);
    let expected = whirlpool::Whirlpool::digest(data);

    let mut h = new_whirlpool();
    h.update(&data[..13]);
    h.update(&data[13..127]);
    h.update(&data[127..]);
    assert_eq!(h.sum().as_slice(), &expected[..]);
}

#[test]
fn reset_reuses_state() {
    use whirlpool::Digest;

    let mut h = new_whirlpool();
    h.update(b"abc");
    assert_eq!(
        h.sum().as_slice(),
        &whirlpool::Whirlpool::digest(b"abc")[..]
    );

    h.reset();
    h.update(b"a");
    assert_eq!(h.sum().as_slice(), &whirlpool::Whirlpool::digest(b"a")[..]);
}

#[test]
fn matches_rustcrypto_whirlpool() {
    use whirlpool::Digest;

    let mut cases: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec![
        alloc::vec![],
        alloc::vec![0x00],
        alloc::vec![0xff],
        alloc::vec![0x00; 31],
        alloc::vec![0xaa; 32],
        alloc::vec![0x55; 33],
        alloc::vec![0x00; 63],
        alloc::vec![0x00; 64],
        alloc::vec![0xff; 64],
        alloc::vec![0x80; 65],
        (0..128u8).collect(),
        (0..1000u32).map(|i| (i * 31 + 7) as u8).collect(),
    ];

    let mut prng = 0x1234_5678_9abc_def0u64;
    for len in [16usize, 64, 95, 192, 513] {
        let mut buf = alloc::vec![0u8; len];
        for slot in &mut buf {
            prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
            *slot = (prng >> 33) as u8;
        }
        cases.push(buf);
    }

    for (idx, data) in cases.iter().enumerate() {
        let got = sum_whirlpool(data);
        let expected = whirlpool::Whirlpool::digest(data);
        assert_eq!(
            got.as_slice(),
            &expected[..],
            "case #{idx} len={} prefix={:02x?}",
            data.len(),
            &data[..data.len().min(8)]
        );
    }
}

#[test]
fn unified_constructors_and_default() {
    use whirlpool::Digest;

    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected = whirlpool::Whirlpool::digest(msg);

    let mut h = Whirlpool::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &expected[..]);

    let mut d = Whirlpool::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &expected[..]);

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        let long_msg: [u8; 220] =
            core::array::from_fn(|i| (i.wrapping_mul(59).wrapping_add(3)) as u8);
        let long_expected = whirlpool::Whirlpool::digest(long_msg);
        let prefix_len = 2 * CHUNK + 13;

        let mut a = Whirlpool::new();
        a.update(&long_msg[..prefix_len]);
        let needed = a.marshal_size();
        let mut buf = [0u8; 256];
        assert_eq!(
            a.marshal_into(&mut buf[..needed - 1]),
            Err(CryptoError::BufferTooSmall)
        );
        let n = a.marshal_into(&mut buf).unwrap();
        assert_eq!(n, needed);

        let mut b = Whirlpool::new();
        b.update(&[0xFFu8; 3 * CHUNK + 5]);
        b.unmarshal_binary(&buf[..n]).unwrap();

        a.update(&long_msg[prefix_len..]);
        b.update(&long_msg[prefix_len..]);
        assert_eq!(a.finalize().as_slice(), &long_expected[..]);
        assert_eq!(b.finalize().as_slice(), &long_expected[..]);

        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        let mut err_target = Whirlpool::new();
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
