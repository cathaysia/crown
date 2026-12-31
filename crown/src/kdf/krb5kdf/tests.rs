use super::*;
use crate::block::aes::Aes;
use crate::block::des::TripleDes;

fn hex_to_bytes(s: &str) -> alloc::vec::Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// RFC 3961 DES3-CBC-HMAC-SHA1 key derivation vectors from OpenSSL
// evpkdf_krb5.txt.
#[test]
fn des3_vectors() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92",
            "0000000155",
            "925179d04591a79b5d3192c4a7e9c289b049c71f6ee604cd",
        ),
        (
            "5e13d31c70ef765746578531cb51c15bf11ca82c97cee9f2",
            "00000001aa",
            "9e58e5a146d9942a101c469845d67a20e3c4259ed913f207",
        ),
        (
            "98e6fd8a04a4b6859b75a176540b9752bad3ecd610a252bc",
            "0000000155",
            "13fef80d763e94ec6d13fd2ca1d085070249dad39808eabf",
        ),
        (
            "622aec25a2fe2cad7094680b7c64940280084c1a7cec92b5",
            "00000001aa",
            "f8dfbf04b097e6d9dc0702686bcb3489d91fd9a4516b703e",
        ),
    ];

    for (key, constant, expected) in cases {
        let cipher = TripleDes::new(&hex_to_bytes(key)).unwrap();
        let out = derive_des3(&cipher, &hex_to_bytes(constant)).unwrap();
        assert_eq!(out, hex_to_bytes(expected), "key {key}");
    }
}

// AES-128/AES-256-CBC KRB5KDF vectors from evpkdf_krb5.txt.
#[test]
fn aes_vectors() {
    let cases: &[(usize, &str, &str, &str)] = &[
        (
            16,
            "42263C6E89F4FC28B8DF68EE09799F15",
            "0000000299",
            "34280A382BC92769B2DA2F9EF066854B",
        ),
        (
            16,
            "42263C6E89F4FC28B8DF68EE09799F15",
            "00000002AA",
            "5B14FC4E250E14DDF9DCCF1AF6674F53",
        ),
        (
            32,
            "FE697B52BC0D3CE14432BA036A92E65BBB52280990A2FA27883998D72AF30161",
            "0000000299",
            "BFAB388BDCB238E9F9C98D6A878304F04D30C82556375AC507A7A852790F4674",
        ),
    ];

    for (key_len, key, constant, expected) in cases {
        let cipher = Aes::new(&hex_to_bytes(key)).unwrap();
        let out = derive(&cipher, *key_len, &hex_to_bytes(constant)).unwrap();
        assert_eq!(out, hex_to_bytes(expected), "constant {constant}");
    }
}

#[test]
fn rejects_invalid_parameters() {
    let cipher = Aes::new(&[0u8; 16]).unwrap();
    // Constant must be 1..block_size bytes.
    assert!(derive(&cipher, 16, &[]).is_err());
    assert!(derive(&cipher, 16, &[0u8; 17]).is_err());
    assert!(derive(&cipher, 0, &[1u8]).is_err());
}

fn fold(n: usize, constant: &[u8]) -> alloc::vec::Vec<u8> {
    let mut block = alloc::vec![0u8; n];
    n_fold(&mut block, constant);
    block
}

// RFC 3961 Appendix A.1 known answers, including the 1-byte and 2-byte
// constants that used to underflow `rbyte` in `n_fold`.
#[test]
fn nfold_rfc3961_appendix_a1() {
    let cases: &[(usize, &str, &str)] = &[
        (8, "012345", "be072631276b1955"),
        (7, "password", "78a07b6caf85fa"),
        (8, "Rough Consensus, and Running Code", "bb6ed30870b7f0e0"),
        (21, "password", "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"),
        (
            24,
            "MASSACHVSETTS INSTITVTE OF TECHNOLOGY",
            "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b",
        ),
        (21, "Q", "518a54a215a8452a518a54a215a8452a518a54a215"),
        (21, "ba", "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
        (8, "kerberos", "6b65726265726f73"),
        (16, "kerberos", "6b65726265726f737b9b5b2b93132b93"),
        (21, "kerberos", "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4"),
        (
            32,
            "kerberos",
            "6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4",
        ),
        // 64-fold and 128-fold of 1-byte, 2-byte and 3-byte inputs.
        (8, "Q", "518a54a215a8452a"),
        (16, "Q", "518a54a215a8452a518a54a215a8452a"),
        (8, "ba", "6261130b9858c2c4"),
        (16, "ba", "6261130b9858c2c41626b13089854c2c"),
        (8, "abc", "2bd7b75ada4e4b76"),
        (16, "abc", "ebd5b55eca6e3b75ad57b25ace9debd5"),
    ];

    for (n, constant, expected) in cases {
        assert_eq!(
            fold(*n, constant.as_bytes()),
            hex_to_bytes(expected),
            "{n}-fold({constant:?})"
        );
    }
}

// Every accepted constant length, including 1 byte, must derive without
// panicking. `constant.len() == block_size` takes the memcpy fast path.
#[test]
fn derive_accepts_every_constant_length() {
    let aes = Aes::new(&[0x11u8; 16]).unwrap();
    for len in 1..=16 {
        let constant = alloc::vec![b'Q'; len];
        let out = derive(&aes, 16, &constant).unwrap();
        assert_eq!(out.len(), 16, "aes constant len {len}");
    }

    let des = TripleDes::new(&[0x22u8; 24]).unwrap();
    for len in 1..=8 {
        let constant = alloc::vec![b'Q'; len];
        let out = derive(&des, 24, &constant).unwrap();
        assert_eq!(out.len(), 24, "des constant len {len}");
    }
}
