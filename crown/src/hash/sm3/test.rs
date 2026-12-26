#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;
use crate::{core::Update, hash::Hash};

#[test]
fn test_sm3_openssl() {
    let content = include_str!("./evpmd_sm3.txt");
    let mut lines = content.lines();

    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if line.starts_with("Digest = ") {
            let mut input = None;
            let mut output = None;

            for line in lines.by_ref() {
                let line = line.trim();
                if line.is_empty() {
                    break;
                }
                if line.starts_with('#') {
                    continue;
                }

                let (rkey, value) = parse_response_line(line);

                match rkey.as_str() {
                    "input" => {
                        input = Some(value);
                    }
                    "output" => {
                        output = Some(value);
                    }
                    _ => {
                        eprintln!("unexpected key: {rkey}");
                    }
                }
            }

            if let (Some(input), Some(output)) = (input, output) {
                let actual = super::sum_sm3(&input);

                assert_eq!(
                    &actual,
                    output.as_slice(),
                    "sm3 test failed for expected {}, got {}",
                    hex::encode(&output),
                    hex::encode(actual)
                );
            }
        }
    }
}

pub fn parse_response_line(line: &str) -> (String, Vec<u8>) {
    let x: Vec<_> = line.split("=").map(|v| v.trim().to_lowercase()).collect();
    match x.as_slice() {
        [key] => (key.to_owned(), vec![]),
        [key, value] => {
            let mut v = vec![];
            if value != "\"\"" {
                v = hex::decode(value).unwrap();
            }
            (key.to_owned(), v)
        }
        _ => unreachable!(),
    }
}

#[cfg(feature = "marshal")]
#[test]
fn test_marsh_unmarsh() {
    use crate::error::CryptoError;
    use crate::hash::HashUser;
    use sm3::Digest;

    let msg: [u8; 220] = core::array::from_fn(|i| (i.wrapping_mul(43).wrapping_add(7)) as u8);
    let expected = sm3::Sm3::digest(msg);

    let mut a = super::Sm3::new();
    let block_size = a.block_size();
    let prefix_len = 2 * block_size + 13;
    a.update(&msg[..prefix_len]);

    let needed = a.marshal_size();
    let mut buf = [0u8; 256];
    assert_eq!(
        a.marshal_into(&mut buf[..needed - 1]),
        Err(CryptoError::BufferTooSmall)
    );
    let n = a.marshal_into(&mut buf).unwrap();
    assert_eq!(n, needed);

    let mut b = super::Sm3::new();
    b.update(&[0xFFu8; 3 * 64 + 5]);
    b.unmarshal_binary(&buf[..n]).unwrap();

    a.update(&msg[prefix_len..]);
    b.update(&msg[prefix_len..]);
    assert_eq!(a.finalize().as_slice(), &expected[..]);
    assert_eq!(b.finalize().as_slice(), &expected[..]);

    let mut bad_magic = buf;
    bad_magic[0] ^= 0xFF;
    let mut err_target = super::Sm3::new();
    assert_eq!(
        err_target.unmarshal_binary(&bad_magic[..n]),
        Err(CryptoError::InvalidHashIdentifier)
    );
    assert_eq!(
        err_target.unmarshal_binary(&buf[..n - 1]),
        Err(CryptoError::InvalidHashState)
    );
}

#[test]
fn unified_constructors_and_default() {
    use sm3::Digest;

    let msg = b"the quick brown fox jumps over the lazy dog";
    let expected = sm3::Sm3::digest(msg);

    let mut h = super::Sm3::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &expected[..]);

    let mut d = super::Sm3::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &expected[..]);
}
