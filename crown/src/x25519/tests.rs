//! RFC 7748 X25519 test vectors and key-type checks.

use super::*;
use alloc::format;
use alloc::string::String;

fn hex(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn hex_str(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

struct FailingRng;

impl CryptoRng for FailingRng {
    fn try_fill_bytes(&mut self, _out: &mut [u8]) -> CryptoResult<()> {
        Err(CryptoError::RngError)
    }
}

/// RFC 7748 §5.2 vector 1: scalar multiplication.
#[test]
fn rfc7748_scalar_mult_1() {
    let scalar = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let expected = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552";
    let mut out = [0u8; 32];
    scalar_mult(&mut out, &scalar, &u);
    assert_eq!(hex_str(&out), expected);
}

/// RFC 7748 §5.2 vector 2.
#[test]
fn rfc7748_scalar_mult_2() {
    let scalar = hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    let u = hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    let expected = "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957";
    let mut out = [0u8; 32];
    scalar_mult(&mut out, &scalar, &u);
    assert_eq!(hex_str(&out), expected);
}

/// RFC 7748 §6.1 Diffie-Hellman.
#[test]
fn rfc7748_diffie_hellman() {
    let alice_priv = X25519PrivateKey::from_bytes(hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob_priv = X25519PrivateKey::from_bytes(hex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let alice_pub_expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let bob_pub_expected = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    let shared_expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    let alice_pub = alice_priv.public_key();
    let bob_pub = bob_priv.public_key();
    assert_eq!(hex_str(alice_pub.as_bytes()), alice_pub_expected);
    assert_eq!(hex_str(&bob_pub.to_bytes()), bob_pub_expected);

    let s1 = alice_priv.diffie_hellman(&bob_pub).unwrap();
    let s2 = bob_priv.diffie_hellman(&alice_pub).unwrap();
    assert_eq!(hex_str(s1.as_bytes()), shared_expected);
    assert_eq!(s1.as_slice(), s2.as_bytes());
    assert_eq!(s1, s2);
}

/// Base-point public derivation is just scalar_mult with u = 9.
#[test]
fn public_from_private_matches_base_scalar() {
    let priv_key = X25519PrivateKey::from_bytes(hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    assert_eq!(hex_str(priv_key.public_key().as_bytes()), expected);
}

/// Clamping: bits 0..2 clear, bit 254 set, bit 255 clear.
#[test]
fn clamp_shape() {
    let mut s = [0xffu8; 32];
    clamp(&mut s);
    assert_eq!(s[0], 248);
    assert_eq!(s[31], 64 | 127);
    assert_eq!(s[31] & 0x80, 0);
}

/// An all-zero shared secret from a low-order peer point returns an error.
#[test]
fn low_order_peer_returns_error() {
    let priv_key = X25519PrivateKey::from_bytes([1u8; PRIVATE_KEY_SIZE]);
    let zero_pub = X25519PublicKey::from_bytes([0u8; PUBLIC_KEY_SIZE]);
    let mut one_pub_bytes = [0u8; PUBLIC_KEY_SIZE];
    one_pub_bytes[0] = 1;
    let one_pub = X25519PublicKey::from_bytes(one_pub_bytes);

    assert_eq!(
        priv_key.diffie_hellman(&zero_pub),
        Err(CryptoError::InvalidKey(
            crate::error::KeyError::SmallOrderPoint
        ))
    );
    assert_eq!(
        priv_key.diffie_hellman(&one_pub),
        Err(CryptoError::InvalidKey(
            crate::error::KeyError::SmallOrderPoint
        ))
    );
}

/// Key generation, slice parsing, and Diffie-Hellman roundtrip.
#[test]
fn generate_and_slice_roundtrips() {
    let mut rng = TestRng::new(0x2551_9001);
    let alice = X25519PrivateKey::generate(&mut rng).unwrap();
    let bob = X25519PrivateKey::generate(&mut rng).unwrap();
    assert_ne!(alice, bob);

    let alice_roundtrip = X25519PrivateKey::from_slice(alice.to_bytes().as_slice()).unwrap();
    assert_eq!(alice, alice_roundtrip);

    let alice_pub = alice.public_key();
    let bob_pub = bob.public_key();
    assert_eq!(
        X25519PublicKey::from_slice(alice_pub.as_bytes()).unwrap(),
        alice_pub
    );
    assert_eq!(
        alice.diffie_hellman(&bob_pub).unwrap(),
        bob.diffie_hellman(&alice_pub).unwrap()
    );

    for bad_len in [0usize, 31, 33] {
        let buf = alloc::vec![0u8; bad_len];
        assert_eq!(
            X25519PrivateKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "32",
                actual: bad_len,
            })
        );
        assert_eq!(
            X25519PublicKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "32",
                actual: bad_len,
            })
        );
    }
}

/// Private keys and shared secrets redact Debug output and zeroize secrets.
#[test]
fn private_key_and_shared_secret_debug_redacted_and_zeroized() {
    assert_eq!(core::mem::size_of::<X25519PrivateKey>(), PRIVATE_KEY_SIZE);
    assert_eq!(core::mem::size_of::<X25519PublicKey>(), PUBLIC_KEY_SIZE);
    assert_eq!(
        core::mem::size_of::<SharedSecret<SHARED_SECRET_SIZE>>(),
        SHARED_SECRET_SIZE
    );
    assert!(core::mem::needs_drop::<X25519PrivateKey>());
    assert!(core::mem::needs_drop::<SharedSecret<SHARED_SECRET_SIZE>>());

    let raw = [0x5au8; PRIVATE_KEY_SIZE];
    let mut sk = X25519PrivateKey::from_bytes(raw);
    let sk_clone = sk.clone();
    assert_eq!(sk, sk_clone);
    assert_eq!(*sk.to_bytes(), raw);

    assert_eq!(format!("{sk:?}"), "X25519PrivateKey { .. }");
    assert_eq!(format!("{sk:#?}"), "X25519PrivateKey { .. }");

    let peer = X25519PrivateKey::from_bytes([0xa5u8; PRIVATE_KEY_SIZE]).public_key();
    let pk_dbg = format!("{peer:?}");
    assert_eq!(
        pk_dbg,
        format!("X25519PublicKey({})", hex_str(peer.as_bytes()))
    );

    let mut ss = sk.diffie_hellman(&peer).unwrap();
    assert_eq!(format!("{ss:?}"), "SharedSecret { len: 32, .. }");
    assert!(!format!("{ss:#?}").contains(&hex_str(ss.as_bytes())));
    assert_ne!(ss.as_bytes(), &[0u8; SHARED_SECRET_SIZE]);
    ss.zeroize_secrets();
    assert_eq!(ss.as_bytes(), &[0u8; SHARED_SECRET_SIZE]);

    sk.zeroize_secrets();
    assert_eq!(sk.0, [0u8; PRIVATE_KEY_SIZE]);
    assert_ne!(sk, sk_clone);
}

#[test]
fn failing_crypto_rng_propagates_without_panicking() {
    let mut rng = FailingRng;
    assert_eq!(
        X25519PrivateKey::generate(&mut rng).unwrap_err(),
        CryptoError::RngError
    );
}
