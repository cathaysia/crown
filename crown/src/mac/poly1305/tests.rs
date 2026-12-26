mod data;

use data::TEST_DATA;

use super::verify;
use crate::core::Update;
use crate::error::CryptoError;
use crate::mac::Mac as _;

struct Test {
    inx: String,
    key: String,
    tag: String,
    state: String,
}

impl Test {
    pub fn input(&self) -> Vec<u8> {
        hex::decode(&self.inx).unwrap()
    }

    pub fn key(&self) -> [u8; 32] {
        hex::decode(&self.key).unwrap().try_into().unwrap()
    }

    pub fn tag(&self) -> [u8; 16] {
        hex::decode(&self.tag).unwrap().try_into().unwrap()
    }

    pub fn initial_state(&self) -> [u64; 3] {
        if self.state.is_empty() {
            return [0; 3];
        }
        let buf = hex::decode(&self.state).unwrap();
        if buf.len() != 3 * 8 {
            panic!("Invalid state length")
        }
        [
            u64::from_be_bytes(buf[0..8].try_into().unwrap()),
            u64::from_be_bytes(buf[8..16].try_into().unwrap()),
            u64::from_be_bytes(buf[16..24].try_into().unwrap()),
        ]
    }
}

fn verify_generic(tag: &[u8; super::Poly1305::TAG_SIZE], msg: &[u8], key: &[u8; 32]) -> bool {
    let tmp = super::sum::sum_generic(msg, key);
    crate::utils::subtle::constant_time_eq(&tmp, tag)
}

fn test_sum_imp(
    unaligned: bool,
    sum_impl: fn(msg: &[u8], key: &[u8; 32]) -> [u8; super::Poly1305::TAG_SIZE],
    verify_impl: fn(tag: &[u8; super::Poly1305::TAG_SIZE], msg: &[u8], key: &[u8; 32]) -> bool,
) {
    for (idx, v) in TEST_DATA.iter().enumerate() {
        if v.initial_state() != [0; 3] {
            continue;
        }

        let mod16 = (idx % 15) + 1;
        let raw_input = v.input();
        let (mut storage, range) = if unaligned {
            unalign_bytes(&raw_input, mod16)
        } else {
            let len = raw_input.len();
            (raw_input, 0..len)
        };
        let inx = &mut storage[range];
        if unaligned {
            assert_eq!((inx.as_ptr() as usize) % 16, mod16);
        }

        let raw_key = v.key();
        let (mut key_storage, key_range) = if unaligned {
            unalign_bytes(&raw_key, mod16)
        } else {
            (raw_key.to_vec(), 0..32)
        };
        let key: &mut [u8; 32] = (&mut key_storage[key_range]).try_into().unwrap();
        if unaligned {
            assert_eq!((key.as_ptr() as usize) % 16, mod16);
        }

        let mut tag = sum_impl(inx, key);

        assert_eq!(hex::encode(tag), hex::encode(v.tag()));
        assert!(verify_impl(&tag, inx, key));

        if !inx.is_empty() && *key != [0u8; 32] {
            inx[0] ^= 0xff;
            assert!(!verify_impl(&tag, inx, key));
            inx[0] ^= 0xff;
        }

        if !inx.is_empty() {
            key[0] ^= 0xff;
            assert!(!verify_impl(&tag, inx, key));
            key[0] ^= 0xff;
        }
        key[16] ^= 0xff;
        assert!(!verify_impl(&tag, inx, key));
        key[16] ^= 0xff;

        tag[0] ^= 0xff;
        assert!(!verify_impl(&tag, inx, key));
        tag[0] ^= 0xff;
    }
}

#[test]
fn test_sum() {
    test_sum_imp(false, super::sum, verify);
}

#[test]
fn test_sum_unaligned() {
    test_sum_imp(true, super::sum, verify);
}

#[test]
fn test_sum_generic() {
    test_sum_imp(false, super::sum::sum_generic, verify_generic);
}

#[test]
fn test_sum_generic_unaligned() {
    test_sum_imp(true, super::sum::sum_generic, verify_generic);
}

#[test]
fn test_poly1305_streaming_unaligned_and_verify() {
    let feed_chunked = |key: &[u8; 32], msg: &[u8]| {
        let mut mac = super::Poly1305::new(key);
        let mut rest = msg;
        for step in [1usize, 7, 16, 17, 64] {
            if rest.is_empty() {
                break;
            }
            let take = step.min(rest.len());
            mac.update(&rest[..take]);
            rest = &rest[take..];
        }
        if !rest.is_empty() {
            mac.update(rest);
        }
        mac
    };

    for (idx, v) in TEST_DATA.iter().enumerate() {
        if v.initial_state() != [0; 3] {
            continue;
        }
        let mod16 = (idx % 15) + 1;
        let (storage, range) = unalign_bytes(&v.input(), mod16);
        let msg = &storage[range];
        let (key_storage, key_range) = unalign_bytes(&v.key(), mod16);
        let key: &[u8; 32] = (&key_storage[key_range]).try_into().unwrap();

        let expected = v.tag();
        assert_eq!(feed_chunked(key, msg).finalize(), expected);
        assert_eq!(feed_chunked(key, msg).verify(&expected), Ok(()));

        let mut flipped = expected;
        flipped[0] ^= 1;
        assert_eq!(
            feed_chunked(key, msg).verify(&flipped),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            feed_chunked(key, msg).verify(&expected[..15]),
            Err(CryptoError::AuthenticationFailed)
        );
        let mut overlong = [0u8; 17];
        overlong[..16].copy_from_slice(&expected);
        assert_eq!(
            feed_chunked(key, msg).verify(&overlong),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            feed_chunked(key, msg).verify(&[]),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

fn unalign_bytes(input: &[u8], mod16: usize) -> (Vec<u8>, core::ops::Range<usize>) {
    assert!((1..16).contains(&mod16));
    // Reserve space for 1..=16 leading canary bytes, input, and 1 trailing canary byte
    // so the backing allocation never reallocates after measuring `as_ptr()`.
    let mut buf = Vec::with_capacity(input.len() + 17);
    let rem = (buf.as_ptr() as usize) % 16;
    let offset = if mod16 > rem {
        mod16 - rem
    } else {
        16 + mod16 - rem
    };
    buf.resize(offset, 0xa5);
    buf.extend_from_slice(input);
    buf.push(0xa5);
    (buf, offset..offset + input.len())
}
