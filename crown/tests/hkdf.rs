mod wycheproof;

use crown::error::{CryptoError, CryptoResult};
use wycheproof::hkdf::*;

fn derive_for_alg(
    alg: &str,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Option<CryptoResult<()>> {
    Some(match alg {
        "SHA-1" => {
            crown::kdf::hkdf::derive(crown::hazmat::hash::sha1::new, secret, salt, info, out)
        }
        "SHA-256" => crown::kdf::hkdf::derive(crown::hash::sha256::new256, secret, salt, info, out),
        "SHA-384" => crown::kdf::hkdf::derive(crown::hash::sha512::new384, secret, salt, info, out),
        "SHA-512" => crown::kdf::hkdf::derive(crown::hash::sha512::new512, secret, salt, info, out),
        _ => return None,
    })
}

#[test]
fn test_hkdf() {
    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;

    for file in HMAC_TESTS {
        let test = get_hkdf_test(file);
        let algorithm = test.algorithm.unwrap().replace("HKDF-", "");

        for g in test.test_groups {
            for t in g.tests {
                let tc_id = t.tc_id.unwrap_or_default();
                let size = t.size.unwrap() as usize;
                let expected_okm = hex::decode(t.okm.unwrap()).unwrap();
                let mut key = vec![0xAAu8; size];

                let res = derive_for_alg(
                    &algorithm,
                    &hex::decode(t.ikm.unwrap()).unwrap(),
                    &hex::decode(t.salt.unwrap()).unwrap(),
                    &hex::decode(t.info.unwrap()).unwrap(),
                    &mut key,
                )
                .unwrap();

                match t.result.unwrap() {
                    HkdfTestVectorResult::Valid => {
                        res.unwrap_or_else(|err| {
                            panic!("{file} tc {tc_id}: valid HKDF vector failed: {err}")
                        });
                        assert_eq!(key, expected_okm, "{file} tc {tc_id}: HKDF OKM mismatch");
                        valid_checked += 1;
                    }
                    HkdfTestVectorResult::Invalid => {
                        if t.flags.iter().any(|f| f == "SizeTooLarge") {
                            assert_eq!(
                                res,
                                Err(CryptoError::InvalidParameter(crown::error::ParameterError::OutOfRange)),
                                "{file} tc {tc_id}: oversized OKM (size={size}) must fail with entropy limit error"
                            );
                            assert!(
                                key.iter().all(|&b| b == 0xAA),
                                "{file} tc {tc_id}: failed derive must not modify output buffer"
                            );
                        } else {
                            assert!(
                                res.is_err() || key != expected_okm,
                                "{file} tc {tc_id}: invalid vector unexpectedly matched OKM"
                            );
                        }
                        invalid_checked += 1;
                    }
                    HkdfTestVectorResult::Acceptable => {
                        panic!("{file} tc {tc_id}: unexpected Acceptable HKDF vector");
                    }
                }
            }
        }
    }

    assert!(
        valid_checked > 0,
        "no valid Wycheproof HKDF vectors checked"
    );
    assert!(
        invalid_checked > 0,
        "no invalid Wycheproof HKDF vectors checked"
    );
}
