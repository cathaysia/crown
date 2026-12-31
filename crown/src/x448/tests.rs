//! RFC 7748 X448 test vectors and key-type checks.

use super::*;
use alloc::format;
use alloc::string::String;

fn hex(s: &str) -> [u8; 56] {
    let mut out = [0u8; 56];
    for i in 0..56 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn hex_str(bytes: &[u8; 56]) -> String {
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
    let scalar = hex("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121\
         700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3");
    let u = hex("06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9\
         814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086");
    let expected = "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f\
e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f";
    let mut out = [0u8; 56];
    scalar_mult(&mut out, &scalar, &u);
    assert_eq!(hex_str(&out), expected.replace('\n', ""));
}

/// RFC 7748 §5.2 vector 2.
#[test]
fn rfc7748_scalar_mult_2() {
    let scalar = hex("203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5\
         38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f");
    let u = hex("0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b\
         165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db");
    let expected = "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7\
ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d";
    let mut out = [0u8; 56];
    scalar_mult(&mut out, &scalar, &u);
    assert_eq!(hex_str(&out), expected.replace('\n', ""));
}

/// RFC 7748 §6.2 Diffie-Hellman.
#[test]
fn rfc7748_diffie_hellman() {
    let alice_priv = X448PrivateKey::from_bytes(hex(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
         d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    ));
    let bob_priv = X448PrivateKey::from_bytes(hex(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d\
         6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
    ));
    let alice_pub_expected = "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0";
    let bob_pub_expected = "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430\
27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609";
    let shared_expected = "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b\
b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";

    let alice_pub = alice_priv.public_key();
    let bob_pub = bob_priv.public_key();
    assert_eq!(
        hex_str(alice_pub.as_bytes()),
        alice_pub_expected.replace('\n', "")
    );
    assert_eq!(
        hex_str(&bob_pub.to_bytes()),
        bob_pub_expected.replace('\n', "")
    );

    let s1 = alice_priv.diffie_hellman(&bob_pub).unwrap();
    let s2 = bob_priv.diffie_hellman(&alice_pub).unwrap();
    assert_eq!(hex_str(s1.as_bytes()), shared_expected.replace('\n', ""));
    assert_eq!(s1.as_slice(), s2.as_bytes());
    assert_eq!(s1, s2);
}

/// RFC 7748 §5.2 iterative vector, one iteration starting from
/// k = u = 5 (56-byte little-endian).
#[test]
fn rfc7748_iterative_one() {
    let k = {
        let mut v = [0u8; 56];
        v[0] = 5;
        v
    };
    let sk = X448PrivateKey::from_bytes(k);
    let pk = X448PublicKey::from_bytes(k);
    let out = sk.diffie_hellman(&pk).unwrap();
    let expected = "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a\
4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113";
    assert_eq!(hex_str(out.as_bytes()), expected.replace('\n', ""));
}

/// Base-point public derivation is scalar_mult with u = 5.
#[test]
fn public_from_private_matches_base_scalar() {
    let priv_key = X448PrivateKey::from_bytes(hex(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
         d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    ));
    let expected = "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0";
    assert_eq!(
        hex_str(priv_key.public_key().as_bytes()),
        expected.replace('\n', "")
    );
}

/// Clamping: bits 0..1 clear, bit 447 set.
#[test]
fn clamp_shape() {
    let mut s = [0xffu8; 56];
    clamp(&mut s);
    assert_eq!(s[0], 252);
    assert_eq!(s[55], 0xff | 128);
    assert_eq!(s[55] & 128, 128);
}

/// An all-zero shared secret is reported as an error (low-order point).
#[test]
fn zero_output_is_err() {
    // u = 0 is a low-order point on curve448; the ladder output is 0.
    let priv_key = X448PrivateKey::from_bytes([1u8; PRIVATE_KEY_SIZE]);
    let zero_pub = X448PublicKey::from_bytes([0u8; PUBLIC_KEY_SIZE]);
    assert_eq!(
        priv_key.diffie_hellman(&zero_pub),
        Err(CryptoError::InvalidKey(
            crate::error::KeyError::SmallOrderPoint
        ))
    );
}

/// Key generation, slice parsing, and Diffie-Hellman roundtrip.
#[test]
fn generate_and_slice_roundtrips() {
    let mut rng = TestRng::new(0x0448_0001);
    let alice = X448PrivateKey::generate(&mut rng).unwrap();
    let bob = X448PrivateKey::generate(&mut rng).unwrap();
    assert_ne!(alice, bob);

    let alice_roundtrip = X448PrivateKey::from_slice(alice.to_bytes().as_slice()).unwrap();
    assert_eq!(alice, alice_roundtrip);

    let alice_pub = alice.public_key();
    let bob_pub = bob.public_key();
    assert_eq!(
        X448PublicKey::from_slice(alice_pub.as_bytes()).unwrap(),
        alice_pub
    );
    assert_eq!(
        alice.diffie_hellman(&bob_pub).unwrap(),
        bob.diffie_hellman(&alice_pub).unwrap()
    );

    for bad_len in [0usize, 55, 57] {
        let buf = alloc::vec![0u8; bad_len];
        assert_eq!(
            X448PrivateKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "56",
                actual: bad_len,
            })
        );
        assert_eq!(
            X448PublicKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "56",
                actual: bad_len,
            })
        );
    }
}

/// Private keys and shared secrets redact Debug output and zeroize secrets.
#[test]
fn private_key_and_shared_secret_debug_redacted_and_zeroized() {
    assert_eq!(core::mem::size_of::<X448PrivateKey>(), PRIVATE_KEY_SIZE);
    assert_eq!(core::mem::size_of::<X448PublicKey>(), PUBLIC_KEY_SIZE);
    assert_eq!(
        core::mem::size_of::<SharedSecret<SHARED_SECRET_SIZE>>(),
        SHARED_SECRET_SIZE
    );
    assert!(core::mem::needs_drop::<X448PrivateKey>());
    assert!(core::mem::needs_drop::<SharedSecret<SHARED_SECRET_SIZE>>());

    let raw = [0x3cu8; PRIVATE_KEY_SIZE];
    let mut sk = X448PrivateKey::from_bytes(raw);
    let sk_clone = sk.clone();
    assert_eq!(sk, sk_clone);
    assert_eq!(*sk.to_bytes(), raw);

    assert_eq!(format!("{sk:?}"), "X448PrivateKey { .. }");
    assert_eq!(format!("{sk:#?}"), "X448PrivateKey { .. }");

    let peer = X448PrivateKey::from_bytes([0xc3u8; PRIVATE_KEY_SIZE]).public_key();
    assert_eq!(
        format!("{peer:?}"),
        format!("X448PublicKey({})", hex_str(peer.as_bytes()))
    );

    let mut ss = sk.diffie_hellman(&peer).unwrap();
    assert_eq!(format!("{ss:?}"), "SharedSecret { len: 56, .. }");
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
        X448PrivateKey::generate(&mut rng).unwrap_err(),
        CryptoError::RngError
    );
}
