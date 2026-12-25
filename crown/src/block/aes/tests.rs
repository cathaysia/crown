use super::*;

#[test]
fn test_powx() {
    let mut p = 1u32;
    (0..POWX.len()).for_each(|i| {
        assert_eq!(POWX[i] as u32, p);
        p <<= 1;
        if p & 0x100 != 0 {
            p ^= POLY;
        }
    });
}

struct CryptTest {
    key: &'static [u8],
    input: &'static [u8],
    output: &'static [u8],
}

const ENCRYPT_TESTS: &[CryptTest] = &[
    // Appendix B.
    CryptTest {
        key: &[
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ],
        input: &[
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ],
        output: &[
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ],
    },
    // Appendix C.1. AES-128
    CryptTest {
        key: &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ],
        input: &[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ],
        output: &[
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ],
    },
    // Appendix C.2. AES-192
    CryptTest {
        key: &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        ],
        input: &[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ],
        output: &[
            0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
            0x71, 0x91,
        ],
    },
    // Appendix C.3. AES-256
    CryptTest {
        key: &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ],
        input: &[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ],
        output: &[
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ],
    },
];

#[test]
fn test_cipher_encrypt() {
    for (i, test) in ENCRYPT_TESTS.iter().enumerate() {
        let cipher = match Aes::new(test.key) {
            Ok(c) => c,
            Err(e) => {
                panic!("Block::new({} bytes) = {}", test.key.len(), e);
            }
        };

        let mut out = test.input.to_vec();
        cipher.encrypt_block(&mut out);

        for (j, (&actual, &expected)) in out.iter().zip(test.output.iter()).enumerate() {
            if actual != expected {
                panic!(
                    "Block.encrypt {}: out[{}] = {:#x}, want {:#x}",
                    i, j, actual, expected
                );
            }
        }
    }
}

#[test]
fn test_cipher_decrypt() {
    for (i, test) in ENCRYPT_TESTS.iter().enumerate() {
        let cipher = match Aes::new(test.key) {
            Ok(c) => c,
            Err(e) => {
                panic!("Block::new({} bytes) = {}", test.key.len(), e);
            }
        };

        let mut plain = test.output.to_vec();
        cipher.decrypt_block(&mut plain);

        for (j, (&actual, &expected)) in plain.iter().zip(test.input.iter()).enumerate() {
            if actual != expected {
                panic!(
                    "decrypt_block {}: plain[{}] = {:#x}, want {:#x}",
                    i, j, actual, expected
                );
            }
        }
    }
}

#[test]
fn test_aes_block() {
    for &keylen in &[128, 192, 256] {
        let key_bytes = keylen / 8;
        let key = vec![0u8; key_bytes];

        match Aes::new(&key) {
            Ok(cipher) => {
                assert_eq!(cipher.block_size(), Aes::BLOCK_SIZE);

                let plaintext = vec![0u8; Aes::BLOCK_SIZE];
                let mut ciphertext = vec![0u8; Aes::BLOCK_SIZE];

                cipher.encrypt_block(&mut ciphertext);
                let mut decrypted = ciphertext.clone();
                cipher.decrypt_block(&mut decrypted);

                assert_eq!(plaintext, decrypted, "AES-{} round trip failed", keylen);
            }
            Err(e) => {
                panic!("AES-{}: Block::new failed: {}", keylen, e);
            }
        }
    }
}

#[test]
fn test_invalid_key_sizes() {
    for &invalid_size in &[0, 8, 15, 17, 23, 25, 31, 33, 64] {
        let key = vec![0u8; invalid_size];
        match Aes::new(&key) {
            Ok(_) => panic!("Expected error for key size {}", invalid_size),
            Err(CryptoError::InvalidKeySize {
                expected: _,
                actual: size,
            }) => assert_eq!(size, invalid_size),
            _ => unreachable!(),
        }
    }
}

#[test]
fn test_block_size() {
    let key = vec![0u8; 16];
    let cipher = Aes::new(&key).unwrap();
    assert_eq!(cipher.block_size(), 16);
}

#[test]
#[should_panic(expected = "inout not full block")]
fn test_encrypt_short_output() {
    let key = vec![0u8; 16];
    let cipher = Aes::new(&key).unwrap();
    let mut dst = vec![0u8; 15]; // Too short
    cipher.encrypt_block(&mut dst);
}

#[test]
fn test_bitsliced_sbox_exhaustive() {
    // Verify the constant-time tower-field S-box and InvS-box are exact
    // inverses and match FIPS-197 values computed directly in GF(2^8).
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                r ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        r
    }

    fn gf_inv(a: u8) -> u8 {
        if a == 0 {
            return 0;
        }
        let mut r = 1u8;
        let mut base = a;
        let mut exp = 254u8;
        while exp != 0 {
            if exp & 1 != 0 {
                r = gf_mul(r, base);
            }
            base = gf_mul(base, base);
            exp >>= 1;
        }
        r
    }

    fn fips_sbox(x: u8) -> u8 {
        let inv = gf_inv(x);
        inv ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63
    }

    for x in 0u8..=255 {
        let expected = fips_sbox(x);
        let actual = generic::sbox_byte(x);
        assert_eq!(actual, expected, "S-box mismatch at {x:#04x}");
        assert_eq!(
            generic::inv_sbox_byte(actual),
            x,
            "InvS-box mismatch at {actual:#04x}"
        );
    }
}

#[test]
fn test_generic_bitsliced_fips197_kat() {
    // Exercise the constant-time bitsliced software fallback directly even
    // when hardware `asm` is enabled.
    for (i, test) in ENCRYPT_TESTS.iter().enumerate() {
        let mut block = BlockExpanded::default();
        block.expand(test.key);

        let mut ct = test.input.to_vec();
        generic::encrypt_block_generic(&block, &mut ct);
        assert_eq!(ct, test.output, "bitsliced encrypt KAT #{i}");

        let mut pt = ct;
        generic::decrypt_block_generic(&block, &mut pt);
        assert_eq!(pt, test.input, "bitsliced decrypt KAT #{i}");
    }
}

#[test]
fn test_generic_bitsliced_differential_rustcrypto() {
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    use aes::{Aes128, Aes192, Aes256};

    for &key_len in &[16usize, 24, 32] {
        for _ in 0..64 {
            let mut key = vec![0u8; key_len];
            let mut pt = [0u8; 16];
            rand::fill(&mut key[..]);
            rand::fill(&mut pt);

            let mut block = BlockExpanded::default();
            block.expand(&key);

            let mut got_ct = pt;
            generic::encrypt_block_generic(&block, &mut got_ct);

            let mut ref_ct = aes::Block::from(pt);
            match key_len {
                16 => Aes128::new_from_slice(&key)
                    .unwrap()
                    .encrypt_block(&mut ref_ct),
                24 => Aes192::new_from_slice(&key)
                    .unwrap()
                    .encrypt_block(&mut ref_ct),
                32 => Aes256::new_from_slice(&key)
                    .unwrap()
                    .encrypt_block(&mut ref_ct),
                _ => unreachable!(),
            }
            assert_eq!(got_ct.as_slice(), &ref_ct[..]);

            let mut got_pt = got_ct;
            generic::decrypt_block_generic(&block, &mut got_pt);
            assert_eq!(got_pt, pt);

            let mut ref_pt = ref_ct;
            match key_len {
                16 => Aes128::new_from_slice(&key)
                    .unwrap()
                    .decrypt_block(&mut ref_pt),
                24 => Aes192::new_from_slice(&key)
                    .unwrap()
                    .decrypt_block(&mut ref_pt),
                32 => Aes256::new_from_slice(&key)
                    .unwrap()
                    .decrypt_block(&mut ref_pt),
                _ => unreachable!(),
            }
            assert_eq!(got_pt.as_slice(), &ref_pt[..]);
        }
    }
}
