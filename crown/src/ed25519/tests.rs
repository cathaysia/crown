use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to32(s: &str) -> [u8; 32] {
    let v = hex_to_bytes(s);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// RFC 8032 section 7.1 TEST 1: empty message.
#[test]
fn rfc8032_test_1() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let public = Ed25519PublicKey::from_bytes(to32(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ));
    let msg: [u8; 0] = [];
    let expected = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    let derived = secret.public_key();
    assert_eq!(derived, public);

    let sig = secret.sign(&msg);
    assert_eq!(sig.as_bytes()[..], hex_to_bytes(expected)[..]);
    assert_eq!(public.verify(&msg, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, &sig), Ok(()));
}

// RFC 8032 section 7.1 TEST 2: 1-byte message.
#[test]
fn rfc8032_test_2() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let public = Ed25519PublicKey::from_bytes(to32(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    ));
    let msg = hex_to_bytes("72");

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg);
    assert_eq!(
        sig.as_bytes()[..],
        hex_to_bytes("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")[..]
    );
    assert_eq!(public.verify(&msg, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, &sig), Ok(()));
}

// RFC 8032 section 7.1 TEST 3: 2-byte message.
#[test]
fn rfc8032_test_3() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    ));
    let public = Ed25519PublicKey::from_bytes(to32(
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    ));
    let msg = hex_to_bytes("af82");

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg);
    assert_eq!(
        sig.as_bytes()[..],
        hex_to_bytes("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")[..]
    );
    assert_eq!(public.verify(&msg, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, &sig), Ok(()));
}

// RFC 8032 section 7.1 TEST 1024: 1023-byte message (message hex taken
// from the RFC; signature cross-checked with the OpenSSL 3.5.8 CLI).
#[test]
fn rfc8032_test_1024() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
    ));
    let public = Ed25519PublicKey::from_bytes(to32(
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    ));
    let msg = hex_to_bytes(concat!(
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98",
        "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8",
        "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d",
        "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc",
        "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe",
        "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e",
        "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef",
        "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7",
        "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1",
        "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2",
        "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24",
        "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270",
        "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc",
        "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07",
        "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba",
        "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a",
        "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e",
        "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7",
        "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c",
        "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8",
        "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df",
        "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08",
        "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649",
        "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4",
        "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3",
        "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e",
        "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f",
        "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5",
        "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1",
        "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d",
        "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c",
        "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0"
    ));

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg);
    assert_eq!(
        sig.as_bytes()[..],
        hex_to_bytes("0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03")[..]
    );
    assert_eq!(public.verify(&msg, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, &sig), Ok(()));
}

// RFC 8032 section 7.1 TEST SHA(abc): the message is SHA-512("abc").
#[test]
fn rfc8032_sha_abc() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    ));
    let public = Ed25519PublicKey::from_bytes(to32(
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    ));
    let msg = hex_to_bytes(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg);
    assert_eq!(
        sig.as_bytes()[..],
        hex_to_bytes("dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704")[..]
    );
    assert_eq!(public.verify(&msg, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, &sig), Ok(()));
}

#[test]
fn rejects_tampering() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let public = secret.public_key();
    let msg = hex_to_bytes("72");
    let sig = secret.sign(&msg);

    // Flipping any message byte breaks verification.
    let mut bad_msg = msg.clone();
    bad_msg[0] ^= 1;
    assert_eq!(
        public.verify(&bad_msg, &sig),
        Err(CryptoError::AuthenticationFailed)
    );

    // A tampered signature fails.
    let mut bad_sig_bytes = sig.to_bytes();
    bad_sig_bytes[63] ^= 1;
    let bad_sig = Ed25519Signature::from_bytes(bad_sig_bytes);
    assert_eq!(
        public.verify(&msg, &bad_sig),
        Err(CryptoError::AuthenticationFailed)
    );

    let mut bad_sig_r_bytes = sig.to_bytes();
    bad_sig_r_bytes[0] ^= 1;
    let bad_sig_r = Ed25519Signature::from_bytes(bad_sig_r_bytes);
    assert_eq!(
        public.verify(&msg, &bad_sig_r),
        Err(CryptoError::AuthenticationFailed)
    );

    // Wrong public key fails.
    let other_secret = Ed25519PrivateKey::from_bytes(to32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let other_public = other_secret.public_key();
    assert_eq!(
        other_public.verify(&msg, &sig),
        Err(CryptoError::AuthenticationFailed)
    );
}

// Non-canonical S (>= L) is rejected outright, matching OpenSSL.
#[test]
fn rejects_non_canonical_s() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let public = secret.public_key();
    let msg = hex_to_bytes("72");
    let sig = secret.sign(&msg);

    let mut bad_bytes = sig.to_bytes();
    bad_bytes[63] = 0xff; // s[31] = 0xff > 0x10
    let bad = Ed25519Signature::from_bytes(bad_bytes);
    assert_eq!(
        public.verify(&msg, &bad),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_strict(&msg, &bad),
        Err(CryptoError::AuthenticationFailed)
    );

    // s == L exactly is also rejected.
    let mut bad_bytes = sig.to_bytes();
    bad_bytes[32..].copy_from_slice(&crate::ed25519::sc::L);
    let bad = Ed25519Signature::from_bytes(bad_bytes);
    assert_eq!(
        public.verify(&msg, &bad),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_strict(&msg, &bad),
        Err(CryptoError::AuthenticationFailed)
    );
}

// An invalid (undecodable) public key or R fails verification.
#[test]
fn rejects_invalid_public_key() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let valid_public = secret.public_key();
    assert!(ge::from_bytes(valid_public.as_bytes()).is_some());

    // Find a canonical y < p where (y^2 - 1)/(d*y^2 + 1) is a quadratic non-residue,
    // exercising the curve-decoding failure path directly.
    let bad_public_bytes = (2u8..=255)
        .map(|y0| {
            let mut enc = [0u8; 32];
            enc[0] = y0;
            enc
        })
        .find(|enc| ge::from_bytes(enc).is_none())
        .expect("canonical off-curve y < p must exist");
    assert!(ge::from_bytes_canonical(&bad_public_bytes).is_none());
    let bad_public = Ed25519PublicKey::from_bytes(bad_public_bytes);

    let msg = hex_to_bytes("72");
    let sig = secret.sign(&msg);
    assert_eq!(
        bad_public.verify(&msg, &sig),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        bad_public.verify_strict(&msg, &sig),
        Err(CryptoError::AuthenticationFailed)
    );

    let mut bad_r_sig_bytes = sig.to_bytes();
    bad_r_sig_bytes[..32].copy_from_slice(&bad_public_bytes);
    let bad_r_sig = Ed25519Signature::from_bytes(bad_r_sig_bytes);
    assert_eq!(
        valid_public.verify_strict(&msg, &bad_r_sig),
        Err(CryptoError::AuthenticationFailed)
    );

    let mut rng = TestRng::new(0xbad_cafe);
    let valid_item = (&valid_public, &sig, msg.as_slice());
    assert_eq!(
        verify_batch(&[valid_item, (&bad_public, &sig, msg.as_slice())], &mut rng),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify_batch(
            &[valid_item, (&valid_public, &bad_r_sig, msg.as_slice())],
            &mut rng
        ),
        Err(CryptoError::AuthenticationFailed)
    );
}

/// Canonical encodings of all 8 edwards25519 small-order torsion points:
/// orders 1, 2, 4, 4, 8, 8, 8, 8.
const SMALL_ORDER_POINTS: [(&str, u8); 8] = [
    // Order 1: (0, 1) (identity)
    (
        "0100000000000000000000000000000000000000000000000000000000000000",
        1,
    ),
    // Order 2: (0, -1) = (0, p - 1)
    (
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        2,
    ),
    // Order 4: (+sqrt(-1), 0)
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        4,
    ),
    // Order 4: (-sqrt(-1), 0)
    (
        "0000000000000000000000000000000000000000000000000000000000000080",
        4,
    ),
    // Order 8: four torsion generators
    (
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        8,
    ),
    (
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        8,
    ),
    (
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        8,
    ),
    (
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        8,
    ),
];

struct TestRng(u64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64 for reproducible test vectors across std and no_std.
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

struct ZeroRng;

impl CryptoRng for ZeroRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        out.fill(0);
        Ok(())
    }
}

fn add_le_256(a: &[u8; 32], b: &[u8; 32]) -> ([u8; 32], bool) {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    (out, carry != 0)
}

fn clamped_scalar_from_secret(secret: &Ed25519PrivateKey) -> [u8; 32] {
    let hash = sha512(&[&secret.0]);
    let mut a = [0u8; 32];
    a.copy_from_slice(&hash[..32]);
    clamp_az(&mut a);
    a
}

/// Craft `(sig, msg)` for a small-order public key `A` where `R = [1]B` is
/// prime-order, `S = 1` is canonical, and `k = H(R || A || msg) mod L` has
/// `k % 8 == 0` so `[S]B - [k]A == R` holds exactly (passes `verify`).
fn craft_forged_small_order_pk_sig(small_pk: &Ed25519PublicKey) -> (Ed25519Signature, [u8; 4]) {
    let mut s = [0u8; 32];
    s[0] = 1;
    let r_bytes = ge::BASE_COMPRESSED;
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s);

    for ctr in 0u32..1024 {
        let msg = ctr.to_le_bytes();
        let k = sc::reduce_wide(&sha512(&[&r_bytes, small_pk.as_bytes(), &msg]));
        if k[0] & 7 == 0 {
            return (Ed25519Signature::from_bytes(sig), msg);
        }
    }
    panic!("failed to find k divisible by 8");
}

/// Craft `(mixed_pk, sig, msg)` for a small-order `R_tor` where `mixed_pk` is
/// canonical and NOT small-order (`A = [a]B + T`), `S` is canonical, and
/// `[S]B - [k]A == R_tor` holds exactly (passes `verify`).
fn craft_forged_small_order_r_sig(
    small_r: &[u8; 32],
) -> (Ed25519PublicKey, Ed25519Signature, [u8; 4]) {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let a_scalar = clamped_scalar_from_secret(&secret);
    let t_gen = ge::from_bytes_canonical(&to32(SMALL_ORDER_POINTS[4].0)).unwrap();

    // A = [a]B + T has order 8*L, so [8]A = [8a]B != O (NOT small-order).
    let mixed_a = ge::add(&ge::scalarmult_base(&a_scalar), &t_gen);
    assert!(!mixed_a.is_small_order());
    let mixed_pk_bytes = ge::to_bytes(&mixed_a);
    let mixed_pk = Ed25519PublicKey::from_bytes(mixed_pk_bytes);

    // Find m in 0..8 such that [m]T == R_tor.
    let mut m_match = None;
    let mut acc = ge::P3::identity();
    for m in 0u8..8 {
        if ge::to_bytes(&acc) == *small_r {
            m_match = Some(m);
            break;
        }
        acc = ge::add(&acc, &t_gen);
    }
    let m = m_match.expect("small_r must lie in the 8-torsion subgroup generated by T");
    let target_k_mod_8 = (8 - m) % 8;

    for ctr in 0u32..1024 {
        let msg = ctr.to_le_bytes();
        let k = sc::reduce_wide(&sha512(&[small_r, &mixed_pk_bytes, &msg]));
        if k[0] % 8 == target_k_mod_8 {
            // S = k * a mod L => [S]B - [k]([a]B + T) = [-k]T = [m]T = R_tor.
            let s = sc::muladd(&k, &a_scalar, &[0u8; 32]);
            let mut sig = [0u8; SIGNATURE_SIZE];
            sig[..32].copy_from_slice(small_r);
            sig[32..].copy_from_slice(&s);
            return (mixed_pk, Ed25519Signature::from_bytes(sig), msg);
        }
    }
    panic!("failed to find matching challenge k mod 8");
}

#[test]
fn verify_strict_rejects_all_eight_small_order_public_keys() {
    let mut seen = Vec::new();
    for &(hex, expected_order) in &SMALL_ORDER_POINTS {
        let pk_bytes = to32(hex);
        let pk = Ed25519PublicKey::from_bytes(pk_bytes);
        assert!(!seen.contains(&pk), "duplicate torsion point {hex}");
        seen.push(pk);

        let pt =
            ge::from_bytes_canonical(&pk_bytes).expect("torsion point must decode canonically");
        assert_eq!(ge::to_bytes(&pt), pk_bytes);
        assert!(pt.is_small_order(), "expected small order for {hex}");

        // Confirm exact subgroup order (1, 2, 4, or 8).
        let mut mult = ge::P3::identity();
        let mut actual_order = 0u8;
        for step in 1u8..=8 {
            mult = ge::add(&mult, &pt);
            if mult.is_identity() {
                actual_order = step;
                break;
            }
        }
        assert_eq!(actual_order, expected_order, "wrong order for {hex}");

        // Crafted signature passes non-strict verify but MUST fail verify_strict.
        let (forged_sig, msg) = craft_forged_small_order_pk_sig(&pk);
        assert_eq!(
            pk.verify(&msg, &forged_sig),
            Ok(()),
            "expected non-strict verify to accept crafted small-order A={hex}"
        );
        assert_eq!(
            pk.verify_strict(&msg, &forged_sig),
            Err(CryptoError::AuthenticationFailed),
            "verify_strict MUST reject small-order public key {hex}"
        );

        // Cross-check against ed25519-dalek's verify_strict.
        let dalek_vk = ed25519_dalek::VerifyingKey::from_bytes(pk.as_bytes()).unwrap();
        let dalek_sig = ed25519_dalek::Signature::from_bytes(forged_sig.as_bytes());
        assert!(dalek_vk.verify_strict(&msg, &dalek_sig).is_err());
    }
}

#[test]
fn verify_strict_rejects_all_eight_small_order_r() {
    let honest_secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let honest_pk = honest_secret.public_key();
    let honest_a = clamped_scalar_from_secret(&honest_secret);
    let honest_sig = honest_secret.sign(b"hello");

    // R = identity with an honest prime-order key satisfies [S]B == O + [k]A
    // when S = k * a mod L, so non-strict verify accepts it.
    let id_r = to32(SMALL_ORDER_POINTS[0].0);
    let k = sc::reduce_wide(&sha512(&[&id_r, honest_pk.as_bytes(), b"id-r"]));
    let s = sc::muladd(&k, &honest_a, &[0u8; 32]);
    let mut id_sig_bytes = [0u8; SIGNATURE_SIZE];
    id_sig_bytes[..32].copy_from_slice(&id_r);
    id_sig_bytes[32..].copy_from_slice(&s);
    let id_sig = Ed25519Signature::from_bytes(id_sig_bytes);
    assert_eq!(honest_pk.verify(b"id-r", &id_sig), Ok(()));
    assert_eq!(
        honest_pk.verify_strict(b"id-r", &id_sig),
        Err(CryptoError::AuthenticationFailed)
    );

    for &(hex, _) in &SMALL_ORDER_POINTS {
        let small_r = to32(hex);

        // Crafted signature with non-small-order mixed A passes non-strict
        // verify, so rejection proves the explicit small-order R check works.
        let (mixed_pk, forged_sig, msg) = craft_forged_small_order_r_sig(&small_r);
        assert_eq!(
            mixed_pk.verify(&msg, &forged_sig),
            Ok(()),
            "expected non-strict verify to accept crafted small-order R={hex}"
        );
        assert_eq!(
            mixed_pk.verify_strict(&msg, &forged_sig),
            Err(CryptoError::AuthenticationFailed),
            "verify_strict MUST reject small-order R={hex}"
        );

        let dalek_vk = ed25519_dalek::VerifyingKey::from_bytes(mixed_pk.as_bytes()).unwrap();
        let dalek_sig = ed25519_dalek::Signature::from_bytes(forged_sig.as_bytes());
        assert!(dalek_vk.verify_strict(&msg, &dalek_sig).is_err());

        // Also rejected when paired with an honest public key.
        let mut swapped_sig_bytes = honest_sig.to_bytes();
        swapped_sig_bytes[..32].copy_from_slice(&small_r);
        let swapped_sig = Ed25519Signature::from_bytes(swapped_sig_bytes);
        assert_eq!(
            honest_pk.verify_strict(b"hello", &swapped_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn verify_strict_rejects_non_canonical_y_ge_p() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let valid_pk = secret.public_key();
    let msg = b"canonical y check";
    let valid_sig = secret.sign(msg);

    let mut non_small_order_y_ge_p_seen = false;

    // Test every non-canonical encoding y in [2^255 - 19, 2^255 - 1] with both
    // sign bits (0 and 1).
    for offset in 0u8..19 {
        for sign_bit in [0u8, 0x80u8] {
            let mut enc = [0xffu8; 32];
            enc[0] = 0xed + offset;
            enc[31] = 0x7f | sign_bit;

            assert!(
                ge::from_bytes_canonical(&enc).is_none(),
                "from_bytes_canonical accepted y = p + {offset}, sign={sign_bit:#x}"
            );

            // Track that non-strict decoding actually yields non-small-order
            // curve points for some y >= p values (so rejection is specifically
            // due to y < p, not just undecodability or small-order checks).
            if let Some(pt) = ge::from_bytes(&enc) {
                if !pt.is_small_order() {
                    non_small_order_y_ge_p_seen = true;
                }
            }

            let bad_pk = Ed25519PublicKey::from_bytes(enc);
            // Reject as public key.
            assert_eq!(
                bad_pk.verify_strict(msg, &valid_sig),
                Err(CryptoError::AuthenticationFailed),
                "verify_strict accepted non-canonical pk y = p + {offset}, sign={sign_bit:#x}"
            );

            // Reject as R.
            let mut bad_r_sig_bytes = valid_sig.to_bytes();
            bad_r_sig_bytes[..32].copy_from_slice(&enc);
            let bad_r_sig = Ed25519Signature::from_bytes(bad_r_sig_bytes);
            assert_eq!(
                valid_pk.verify_strict(msg, &bad_r_sig),
                Err(CryptoError::AuthenticationFailed),
                "verify_strict accepted non-canonical R y = p + {offset}, sign={sign_bit:#x}"
            );
        }
    }
    assert!(non_small_order_y_ge_p_seen);

    // Non-canonical encodings of y = p (order-4 (±sqrt(-1), 0)) and y = p + 1
    // (identity (0, 1)) satisfy non-strict `verify` with crafted signatures,
    // yet MUST fail `verify_strict`.
    for (offset, sign_bit) in [(0u8, 0u8), (0u8, 0x80u8), (1u8, 0u8)] {
        let mut noncanon_bytes = [0xffu8; 32];
        noncanon_bytes[0] = 0xed + offset;
        noncanon_bytes[31] = 0x7f | sign_bit;
        let noncanon_pk = Ed25519PublicKey::from_bytes(noncanon_bytes);
        let (forged_sig, forged_msg) = craft_forged_small_order_pk_sig(&noncanon_pk);
        assert_eq!(noncanon_pk.verify(&forged_msg, &forged_sig), Ok(()));
        assert_eq!(
            noncanon_pk.verify_strict(&forged_msg, &forged_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn verify_strict_rejects_neg_zero_encoding() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let valid_pk = secret.public_key();
    let msg = b"neg-zero check";
    let valid_sig = secret.sign(msg);

    // y = 1, x = 0 with sign bit = 1
    let mut neg_zero_1 = [0u8; 32];
    neg_zero_1[0] = 1;
    neg_zero_1[31] = 0x80;

    // y = p - 1, x = 0 with sign bit = 1
    let mut neg_zero_p_minus_1 = [0xffu8; 32];
    neg_zero_p_minus_1[0] = 0xec;
    neg_zero_p_minus_1[31] = 0xff;

    for bad_enc in [neg_zero_1, neg_zero_p_minus_1] {
        assert!(ge::from_bytes(&bad_enc).is_some());
        assert!(ge::from_bytes_canonical(&bad_enc).is_none());

        let bad_pk = Ed25519PublicKey::from_bytes(bad_enc);
        // Craft a signature accepted by non-strict verify so rejection proves
        // strict decoding rejects -0 rather than failing on a mismatched S.
        let (forged_sig, forged_msg) = craft_forged_small_order_pk_sig(&bad_pk);
        assert_eq!(bad_pk.verify(&forged_msg, &forged_sig), Ok(()));
        assert_eq!(
            bad_pk.verify_strict(&forged_msg, &forged_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // Also rejected when placed in R.
        let mut bad_r_sig_bytes = valid_sig.to_bytes();
        bad_r_sig_bytes[..32].copy_from_slice(&bad_enc);
        let bad_r_sig = Ed25519Signature::from_bytes(bad_r_sig_bytes);
        assert_eq!(
            valid_pk.verify_strict(msg, &bad_r_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn verify_strict_rejects_malleable_signatures() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let public = secret.public_key();
    let a_scalar = clamped_scalar_from_secret(&secret);
    let msg = b"malleability test";
    let sig = secret.sign(msg);
    assert_eq!(public.verify_strict(msg, &sig), Ok(()));

    // 1. S + L malleability.
    let s_orig: [u8; 32] = sig.as_bytes()[32..].try_into().unwrap();
    let (s_plus_l, overflow) = add_le_256(&s_orig, &sc::L);
    assert!(!overflow);
    let mut sig_s_plus_l_bytes = sig.to_bytes();
    sig_s_plus_l_bytes[32..].copy_from_slice(&s_plus_l);
    let sig_s_plus_l = Ed25519Signature::from_bytes(sig_s_plus_l_bytes);
    assert_eq!(
        public.verify(msg, &sig_s_plus_l),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_strict(msg, &sig_s_plus_l),
        Err(CryptoError::AuthenticationFailed)
    );

    // 2. R + T (mutating R by each non-identity torsion point T).
    let r_orig = ge::from_bytes_canonical(sig.as_bytes()[..32].try_into().unwrap()).unwrap();
    for &(hex, _) in &SMALL_ORDER_POINTS[1..] {
        let t = ge::from_bytes_canonical(&to32(hex)).unwrap();
        let r_shifted = ge::to_bytes(&ge::add(&r_orig, &t));
        let mut bad_sig_bytes = sig.to_bytes();
        bad_sig_bytes[..32].copy_from_slice(&r_shifted);
        let bad_sig = Ed25519Signature::from_bytes(bad_sig_bytes);
        assert_eq!(
            public.verify_strict(msg, &bad_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // 3. Cofactored-valid malleable signature: R = [r]B + T (mixed-order,
        // NOT small-order), k = H(R || A || msg) mod L, S = (r + k*a) mod L.
        // Here [8]([S]B - R - [k]A) == O, yet cofactorless verify_strict rejects.
        let mut r_scalar = [0u8; 32];
        r_scalar[0] = 7;
        let r_mixed_pt = ge::add(&ge::scalarmult_base(&r_scalar), &t);
        assert!(!r_mixed_pt.is_small_order());
        let r_mixed = ge::to_bytes(&r_mixed_pt);
        let k = sc::reduce_wide(&sha512(&[&r_mixed, public.as_bytes(), msg]));
        let s_mal = sc::muladd(&k, &a_scalar, &r_scalar);
        let mut mal_sig_bytes = [0u8; SIGNATURE_SIZE];
        mal_sig_bytes[..32].copy_from_slice(&r_mixed);
        mal_sig_bytes[32..].copy_from_slice(&s_mal);
        let mal_sig = Ed25519Signature::from_bytes(mal_sig_bytes);

        // Confirm [8]([S]B - [k]A - R) == O (cofactored equation holds),
        // while strict cofactorless verification rejects.
        let a_pt = ge::from_bytes_canonical(public.as_bytes()).unwrap();
        let neg_a = ge::P3 {
            x: fe::neg(&a_pt.x),
            y: a_pt.y,
            z: a_pt.z,
            t: fe::neg(&a_pt.t),
        };
        let neg_r = ge::P3 {
            x: fe::neg(&r_mixed_pt.x),
            y: r_mixed_pt.y,
            z: r_mixed_pt.z,
            t: fe::neg(&r_mixed_pt.t),
        };
        let diff = ge::add(
            &ge::add(&ge::scalarmult_base(&s_mal), &ge::scalarmult(&neg_a, &k)),
            &neg_r,
        );
        assert!(!diff.is_identity());
        assert!(diff.mul_by_cofactor().is_identity());
        assert_eq!(
            public.verify_strict(msg, &mal_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // 4. R + small-order point crafted against a small-order key (order 2).
    let ord2_pk = Ed25519PublicKey::from_bytes(to32(SMALL_ORDER_POINTS[1].0));
    let (forged_sig, forged_msg) = craft_forged_small_order_pk_sig(&ord2_pk);
    assert_eq!(ord2_pk.verify(&forged_msg, &forged_sig), Ok(()));
    assert_eq!(
        ord2_pk.verify_strict(&forged_msg, &forged_sig),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn verify_batch_empty_and_single() {
    let mut rng = TestRng::new(0x1234_5678);
    assert_eq!(verify_batch(&[], &mut rng), Ok(()));
    assert_eq!(verify_batch(&[], &mut ZeroRng), Ok(()));

    let secret = Ed25519PrivateKey::from_bytes(to32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let public = secret.public_key();
    let msg = b"single item batch";
    let sig = secret.sign(msg);

    assert_eq!(
        verify_batch(&[(&public, &sig, msg.as_slice())], &mut rng),
        Ok(())
    );

    let mut bad_sig_bytes = sig.to_bytes();
    bad_sig_bytes[63] ^= 1;
    let bad_sig = Ed25519Signature::from_bytes(bad_sig_bytes);
    assert_eq!(
        verify_batch(&[(&public, &bad_sig, msg.as_slice())], &mut rng),
        Err(CryptoError::AuthenticationFailed)
    );

    let small_pk = Ed25519PublicKey::from_bytes(to32(SMALL_ORDER_POINTS[0].0));
    let (forged_sig, forged_msg) = craft_forged_small_order_pk_sig(&small_pk);
    assert_eq!(
        verify_batch(&[(&small_pk, &forged_sig, forged_msg.as_slice())], &mut rng),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn verify_batch_sixteen_valid_and_single_bit_flips() {
    const N: usize = 16;
    let mut keygen_rng = TestRng::new(0xfeed_face_cafe_babe);

    let mut pks = [Ed25519PublicKey::from_bytes([0u8; PUBLIC_KEY_SIZE]); N];
    let mut sigs = [Ed25519Signature::from_bytes([0u8; SIGNATURE_SIZE]); N];
    let mut msgs = [[0u8; 24]; N];

    for i in 0..N {
        let secret = Ed25519PrivateKey::generate(&mut keygen_rng).unwrap();
        keygen_rng.try_fill_bytes(&mut msgs[i]).unwrap();
        pks[i] = secret.public_key();
        sigs[i] = secret.sign(&msgs[i]);
        assert_eq!(pks[i].verify_strict(&msgs[i], &sigs[i]), Ok(()));
    }

    let items: Vec<(&Ed25519PublicKey, &Ed25519Signature, &[u8])> = (0..N)
        .map(|i| (&pks[i], &sigs[i], msgs[i].as_slice()))
        .collect();

    let mut batch_rng = TestRng::new(0x0102_0304_0506_0708);
    assert_eq!(verify_batch(&items, &mut batch_rng), Ok(()));
    // All-zero RNG exercises the non-zero weight guard (z_i = 1).
    assert_eq!(verify_batch(&items, &mut ZeroRng), Ok(()));

    // Flip 1 bit in msg, R, S, or pk at first, middle, and last positions.
    for target in [0usize, 7, 15] {
        // 1-bit flip in message
        let mut bad_msg = msgs[target];
        bad_msg[target % bad_msg.len()] ^= 0x01;
        let mut bad_items = items.clone();
        bad_items[target] = (&pks[target], &sigs[target], bad_msg.as_slice());
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed),
            "batch accepted flipped msg at {target}"
        );
        assert_eq!(
            verify_batch(&bad_items, &mut ZeroRng),
            Err(CryptoError::AuthenticationFailed),
            "batch with ZeroRng accepted flipped msg at {target}"
        );

        // 1-bit flip in R
        let mut bad_sig_r_bytes = sigs[target].to_bytes();
        bad_sig_r_bytes[target % 32] ^= 0x04;
        let bad_sig_r = Ed25519Signature::from_bytes(bad_sig_r_bytes);
        let mut bad_items = items.clone();
        bad_items[target] = (&pks[target], &bad_sig_r, msgs[target].as_slice());
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed),
            "batch accepted flipped R at {target}"
        );

        // 1-bit flip in S (including top byte 63 on target == 15)
        let mut bad_sig_s_bytes = sigs[target].to_bytes();
        let s_idx = if target == 15 { 63 } else { 32 + target };
        bad_sig_s_bytes[s_idx] ^= 0x08;
        let bad_sig_s = Ed25519Signature::from_bytes(bad_sig_s_bytes);
        let mut bad_items = items.clone();
        bad_items[target] = (&pks[target], &bad_sig_s, msgs[target].as_slice());
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed),
            "batch accepted flipped S at {target}"
        );

        // 1-bit flip in public key
        let mut bad_pk_bytes = pks[target].to_bytes();
        bad_pk_bytes[target % 32] ^= 0x02;
        let bad_pk = Ed25519PublicKey::from_bytes(bad_pk_bytes);
        let mut bad_items = items.clone();
        bad_items[target] = (&bad_pk, &sigs[target], msgs[target].as_slice());
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed),
            "batch accepted flipped pk at {target}"
        );
    }

    // Swapping two valid public keys guarantees all points decode canonically
    // and are non-small-order, exercising the randomized batch equation itself.
    let mut swapped = items.clone();
    swapped[3] = (&pks[4], &sigs[3], msgs[3].as_slice());
    assert_eq!(
        verify_batch(&swapped, &mut batch_rng),
        Err(CryptoError::AuthenticationFailed)
    );

    // Mutually cancelling forged scalars: S_0' = S_0 + 1 (mod L),
    // S_1' = S_1 - 1 (mod L). Under constant weights (ZeroRng -> z_i = 1),
    // the errors cancel out and pass; under randomized weights (TestRng),
    // verify_batch MUST reject, proving per-item RNG blinding is active.
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut l_minus_1 = sc::L;
    l_minus_1[0] -= 1;

    let mut sig0_plus_bytes = sigs[0].to_bytes();
    let s0: [u8; 32] = sig0_plus_bytes[32..].try_into().unwrap();
    sig0_plus_bytes[32..].copy_from_slice(&sc::muladd(&one, &s0, &one));
    let sig0_plus = Ed25519Signature::from_bytes(sig0_plus_bytes);

    let mut sig1_minus_bytes = sigs[1].to_bytes();
    let s1: [u8; 32] = sig1_minus_bytes[32..].try_into().unwrap();
    sig1_minus_bytes[32..].copy_from_slice(&sc::muladd(&one, &s1, &l_minus_1));
    let sig1_minus = Ed25519Signature::from_bytes(sig1_minus_bytes);

    let forged_pair = [
        (&pks[0], &sig0_plus, msgs[0].as_slice()),
        (&pks[1], &sig1_minus, msgs[1].as_slice()),
    ];
    assert_eq!(
        pks[0].verify_strict(&msgs[0], &sig0_plus),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        pks[1].verify_strict(&msgs[1], &sig1_minus),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(verify_batch(&forged_pair, &mut ZeroRng), Ok(()));
    assert_eq!(
        verify_batch(&forged_pair, &mut batch_rng),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn verify_batch_rejects_small_order_and_non_canonical_items() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let valid_pk = secret.public_key();
    let valid_msg = b"valid batch item";
    let valid_sig = secret.sign(valid_msg);
    let valid_item = (&valid_pk, &valid_sig, valid_msg.as_slice());
    let mut rng = TestRng::new(0xdead_beef);

    // Every small-order public key (crafted to pass non-strict verify) must be
    // rejected inside a batch, both as leading and trailing items.
    for &(hex, _) in &SMALL_ORDER_POINTS {
        let small_pk = Ed25519PublicKey::from_bytes(to32(hex));
        let (forged_sig, forged_msg) = craft_forged_small_order_pk_sig(&small_pk);
        assert_eq!(small_pk.verify(&forged_msg, &forged_sig), Ok(()));
        let bad_item = (&small_pk, &forged_sig, forged_msg.as_slice());
        assert_eq!(
            verify_batch(&[valid_item, bad_item], &mut rng),
            Err(CryptoError::AuthenticationFailed),
            "verify_batch accepted trailing small-order pk {hex}"
        );
        assert_eq!(
            verify_batch(&[bad_item, valid_item, valid_item], &mut rng),
            Err(CryptoError::AuthenticationFailed),
            "verify_batch accepted leading small-order pk {hex}"
        );
    }

    // Every small-order R (crafted to pass non-strict verify) must be rejected
    // inside a batch.
    for &(hex, _) in &SMALL_ORDER_POINTS {
        let small_r = to32(hex);
        let (mixed_pk, forged_sig, forged_msg) = craft_forged_small_order_r_sig(&small_r);
        assert_eq!(mixed_pk.verify(&forged_msg, &forged_sig), Ok(()));
        let bad_item = (&mixed_pk, &forged_sig, forged_msg.as_slice());
        assert_eq!(
            verify_batch(&[valid_item, bad_item], &mut rng),
            Err(CryptoError::AuthenticationFailed),
            "verify_batch accepted small-order R {hex}"
        );
        assert_eq!(
            verify_batch(&[bad_item, valid_item], &mut rng),
            Err(CryptoError::AuthenticationFailed),
            "verify_batch accepted leading small-order R {hex}"
        );
    }

    // Non-canonical S == L and S + L inside a batch are rejected.
    let mut exact_l_sig_bytes = valid_sig.to_bytes();
    exact_l_sig_bytes[32..].copy_from_slice(&sc::L);
    let exact_l_sig = Ed25519Signature::from_bytes(exact_l_sig_bytes);
    assert_eq!(
        verify_batch(
            &[valid_item, (&valid_pk, &exact_l_sig, valid_msg.as_slice())],
            &mut rng
        ),
        Err(CryptoError::AuthenticationFailed)
    );

    let s_orig: [u8; 32] = valid_sig.as_bytes()[32..].try_into().unwrap();
    let (s_plus_l, _) = add_le_256(&s_orig, &sc::L);
    let mut bad_s_sig_bytes = valid_sig.to_bytes();
    bad_s_sig_bytes[32..].copy_from_slice(&s_plus_l);
    let bad_s_sig = Ed25519Signature::from_bytes(bad_s_sig_bytes);
    assert_eq!(
        verify_batch(
            &[valid_item, (&valid_pk, &bad_s_sig, valid_msg.as_slice())],
            &mut rng
        ),
        Err(CryptoError::AuthenticationFailed)
    );

    // Non-canonical y >= p and -0 in both pk and R positions are rejected even when
    // paired with signatures that algebraically satisfy the non-strict equation.
    let mut noncanon_id = [0xffu8; 32];
    noncanon_id[0] = 0xee;
    noncanon_id[31] = 0x7f;

    let mut neg_zero_id = [0u8; 32];
    neg_zero_id[0] = 1;
    neg_zero_id[31] = 0x80;

    let a_scalar = clamped_scalar_from_secret(&secret);

    for bad_enc in [noncanon_id, neg_zero_id] {
        let bad_pk = Ed25519PublicKey::from_bytes(bad_enc);
        // Invalid pk paired with a forged signature passing non-strict verify.
        let (forged_sig, forged_msg) = craft_forged_small_order_pk_sig(&bad_pk);
        assert_eq!(bad_pk.verify(&forged_msg, &forged_sig), Ok(()));
        assert_eq!(
            verify_batch(
                &[valid_item, (&bad_pk, &forged_sig, forged_msg.as_slice())],
                &mut rng
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        // Invalid R with S = k * a mod L so [S]B == O + [k]A holds algebraically
        // under non-canonical decoding (both encodings decode to identity O).
        let k = sc::reduce_wide(&sha512(&[&bad_enc, valid_pk.as_bytes(), valid_msg]));
        let s = sc::muladd(&k, &a_scalar, &[0u8; 32]);
        let mut bad_r_sig_bytes = [0u8; SIGNATURE_SIZE];
        bad_r_sig_bytes[..32].copy_from_slice(&bad_enc);
        bad_r_sig_bytes[32..].copy_from_slice(&s);
        let bad_r_sig = Ed25519Signature::from_bytes(bad_r_sig_bytes);
        assert_eq!(
            verify_batch(
                &[valid_item, (&valid_pk, &bad_r_sig, valid_msg.as_slice())],
                &mut rng
            ),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

// RFC 8032 §7.2 Test Vectors for Ed25519ctx (foo, bar, foo2, foo3).
#[test]
fn rfc8032_ed25519ctx_vectors() {
    let vectors: [(&str, &str, &str, &str, &str, &str); 4] = [
        (
            "foo",
            "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
            "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
            "f726936d19c800494e3fdaff20b276a8",
            "666f6f",
            "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a\
             8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d",
        ),
        (
            "bar",
            "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
            "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
            "f726936d19c800494e3fdaff20b276a8",
            "626172",
            "fc60d5872fc46b3aa69f8b5b4351d5808f92bcc044606db097abab6dbcb1aee3\
             216c48e8b3b66431b5b186d1d28f8ee15a5ca2df6668346291c2043d4eb3e90d",
        ),
        (
            "foo2",
            "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
            "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
            "508e9e6882b979fea900f62adceaca35",
            "666f6f",
            "8b70c1cc8310e1de20ac53ce28ae6e7207f33c3295e03bb5c0732a1d20dc6490\
             8922a8b052cf99b7c4fe107a5abb5b2c4085ae75890d02df26269d8945f84b0b",
        ),
        (
            "foo3",
            "ab9c2853ce297ddab85c993b3ae14bcad39b2c682beabc27d6d4eb20711d6560",
            "0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772",
            "f726936d19c800494e3fdaff20b276a8",
            "666f6f",
            "21655b5f1aa965996b3f97b3c849eafba922a0a62992f73b3d1b73106a84ad85\
             e9b86a7b6005ea868337ff2d20a7f5fbd4cd10b0be49a68da2b2e0dc0ad8960f",
        ),
    ];

    for (name, sk_hex, pk_hex, msg_hex, ctx_hex, sig_hex) in vectors {
        let secret = Ed25519PrivateKey::from_bytes(to32(sk_hex));
        let public = Ed25519PublicKey::from_bytes(to32(pk_hex));
        let msg = hex_to_bytes(msg_hex);
        let ctx = hex_to_bytes(ctx_hex);
        let expected = hex_to_bytes(sig_hex);

        assert_eq!(secret.public_key(), public, "{name}: pk");
        let sig = secret.sign_ctx(&msg, &ctx).unwrap();
        assert_eq!(sig.as_bytes()[..], expected[..], "{name}: sig");
        assert_eq!(
            public.verify_ctx(&msg, &ctx, &sig),
            Ok(()),
            "{name}: verify_ctx"
        );
        assert_eq!(
            public.verify_ctx_strict(&msg, &ctx, &sig),
            Ok(()),
            "{name}: verify_ctx_strict"
        );

        // Wrong context must be rejected.
        assert_eq!(
            public.verify_ctx(&msg, b"wrong", &sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            public.verify_ctx_strict(&msg, b"wrong", &sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            public.verify_ctx(&msg, b"", &sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            public.verify_ctx_strict(&msg, b"", &sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // Tampered message or signature must be rejected.
        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 1;
        assert_eq!(
            public.verify_ctx(&bad_msg, &ctx, &sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            public.verify_ctx_strict(&bad_msg, &ctx, &sig),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut bad_sig_bytes = sig.to_bytes();
        bad_sig_bytes[0] ^= 1;
        let bad_sig = Ed25519Signature::from_bytes(bad_sig_bytes);
        assert_eq!(
            public.verify_ctx(&msg, &ctx, &bad_sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            public.verify_ctx_strict(&msg, &ctx, &bad_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

// RFC 8032 §7.3 Test Vector for Ed25519ph (TEST abc).
#[test]
fn rfc8032_ed25519ph_test_abc() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    ));
    let public = Ed25519PublicKey::from_bytes(to32(
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    ));
    let msg = b"abc";
    let expected_ph = hex_to_bytes(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    let expected_sig = hex_to_bytes(
        "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41\
         31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406",
    );

    assert_eq!(secret.public_key(), public);
    let ph = prehash(msg);
    assert_eq!(ph[..], expected_ph[..]);

    let sig = secret.sign_ph(&ph, b"").unwrap();
    assert_eq!(sig.as_bytes()[..], expected_sig[..]);
    assert_eq!(public.verify_ph(&ph, b"", &sig), Ok(()));
    assert_eq!(public.verify_ph_strict(&ph, b"", &sig), Ok(()));

    // Wrong context fails.
    assert_eq!(
        public.verify_ph(&ph, b"foo", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&ph, b"foo", &sig),
        Err(CryptoError::AuthenticationFailed)
    );

    // Tampered prehash fails.
    let mut bad_ph = ph;
    bad_ph[0] ^= 1;
    assert_eq!(
        public.verify_ph(&bad_ph, b"", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&bad_ph, b"", &sig),
        Err(CryptoError::AuthenticationFailed)
    );

    // Non-empty context roundtrip.
    let sig_ctx_foo = secret.sign_ph(&ph, b"foo").unwrap();
    assert_ne!(sig_ctx_foo, sig);
    assert_eq!(public.verify_ph(&ph, b"foo", &sig_ctx_foo), Ok(()));
    assert_eq!(public.verify_ph_strict(&ph, b"foo", &sig_ctx_foo), Ok(()));
    assert_eq!(
        public.verify_ph(&ph, b"", &sig_ctx_foo),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&ph, b"bar", &sig_ctx_foo),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn ed25519_domain_separation_and_context_limits() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let public = secret.public_key();
    let msg = b"domain separation message";
    let ph = prehash(msg);

    let sig_pure = secret.sign(msg);
    let sig_ctx_empty = secret.sign_ctx(msg, b"").unwrap();
    let sig_ctx_of_ph = secret.sign_ctx(&ph, b"").unwrap();
    let sig_ph_empty = secret.sign_ph(&ph, b"").unwrap();

    // Pure Ed25519 must NOT verify under Ed25519ctx (even with empty context)
    // and vice versa.
    assert_eq!(public.verify_strict(msg, &sig_pure), Ok(()));
    assert_eq!(
        public.verify_ctx(msg, b"", &sig_pure),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ctx_strict(msg, b"", &sig_pure),
        Err(CryptoError::AuthenticationFailed)
    );

    assert_eq!(public.verify_ctx_strict(msg, b"", &sig_ctx_empty), Ok(()));
    assert_eq!(
        public.verify(msg, &sig_ctx_empty),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_strict(msg, &sig_ctx_empty),
        Err(CryptoError::AuthenticationFailed)
    );

    // Ed25519ctx over prehash(msg) must NOT verify under Ed25519ph and vice versa.
    assert_eq!(public.verify_ctx_strict(&ph, b"", &sig_ctx_of_ph), Ok(()));
    assert_eq!(
        public.verify_ph(&ph, b"", &sig_ctx_of_ph),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&ph, b"", &sig_ctx_of_ph),
        Err(CryptoError::AuthenticationFailed)
    );

    assert_eq!(public.verify_ph_strict(&ph, b"", &sig_ph_empty), Ok(()));
    assert_eq!(
        public.verify_ctx(&ph, b"", &sig_ph_empty),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ctx_strict(&ph, b"", &sig_ph_empty),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ctx(msg, b"", &sig_ph_empty),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify(&ph, &sig_ph_empty),
        Err(CryptoError::AuthenticationFailed)
    );

    // Max context length (255 bytes) succeeds for both ctx and ph, and flipping
    // the final context byte breaks verification (all 255 bytes absorbed).
    let max_ctx = [0x42u8; MAX_CONTEXT_SIZE];
    let mut max_ctx_flipped = max_ctx;
    max_ctx_flipped[MAX_CONTEXT_SIZE - 1] ^= 0x01;

    let sig_max_ctx = secret.sign_ctx(msg, &max_ctx).unwrap();
    assert_eq!(public.verify_ctx(msg, &max_ctx, &sig_max_ctx), Ok(()));
    assert_eq!(
        public.verify_ctx_strict(msg, &max_ctx, &sig_max_ctx),
        Ok(())
    );
    assert_eq!(
        public.verify_ctx(msg, &max_ctx_flipped, &sig_max_ctx),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ctx_strict(msg, &max_ctx_flipped, &sig_max_ctx),
        Err(CryptoError::AuthenticationFailed)
    );

    let sig_max_ph = secret.sign_ph(&ph, &max_ctx).unwrap();
    assert_eq!(public.verify_ph(&ph, &max_ctx, &sig_max_ph), Ok(()));
    assert_eq!(public.verify_ph_strict(&ph, &max_ctx, &sig_max_ph), Ok(()));
    assert_eq!(
        public.verify_ph(&ph, &max_ctx_flipped, &sig_max_ph),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&ph, &max_ctx_flipped, &sig_max_ph),
        Err(CryptoError::AuthenticationFailed)
    );

    // Oversized context (256 bytes): craft equation-satisfying signatures under
    // the truncated length byte (`256 as u8 == 0`) with canonical non-small-order
    // A and R so rejection proves the explicit `context.len() > MAX_CONTEXT_SIZE`
    // guard ran even in release builds (where `debug_assert!` is stripped).
    let oversized_ctx = [0x42u8; MAX_CONTEXT_SIZE + 1];
    let a_scalar = clamped_scalar_from_secret(&secret);
    let mut r_big = [0u8; 32];
    r_big[0] = 9;
    let r_big_bytes = ge::to_bytes(&ge::scalarmult_base(&r_big));
    let wrapped_hash = |phflag: u8, payload: &[u8]| -> [u8; 64] {
        let mut h = new512();
        h.update(DOM2_PREFIX);
        h.update(&[phflag, oversized_ctx.len() as u8]);
        h.update(&oversized_ctx);
        h.update(&r_big_bytes);
        h.update(public.as_bytes());
        h.update(payload);
        h.finalize()
    };

    let k_big_ctx = sc::reduce_wide(&wrapped_hash(0, msg));
    let s_big_ctx = sc::muladd(&k_big_ctx, &a_scalar, &r_big);
    let mut sig_big_ctx_bytes = [0u8; SIGNATURE_SIZE];
    sig_big_ctx_bytes[..32].copy_from_slice(&r_big_bytes);
    sig_big_ctx_bytes[32..].copy_from_slice(&s_big_ctx);
    let sig_big_ctx = Ed25519Signature::from_bytes(sig_big_ctx_bytes);

    let k_big_ph = sc::reduce_wide(&wrapped_hash(1, &ph));
    let s_big_ph = sc::muladd(&k_big_ph, &a_scalar, &r_big);
    let mut sig_big_ph_bytes = [0u8; SIGNATURE_SIZE];
    sig_big_ph_bytes[..32].copy_from_slice(&r_big_bytes);
    sig_big_ph_bytes[32..].copy_from_slice(&s_big_ph);
    let sig_big_ph = Ed25519Signature::from_bytes(sig_big_ph_bytes);

    assert_eq!(
        public.verify_ctx(msg, &oversized_ctx, &sig_big_ctx),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ctx_strict(msg, &oversized_ctx, &sig_big_ctx),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph(&ph, &oversized_ctx, &sig_big_ph),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&ph, &oversized_ctx, &sig_big_ph),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn sign_ctx_rejects_oversized_context() {
    let secret = Ed25519PrivateKey::from_bytes([1u8; SECRET_KEY_SIZE]);
    let oversized = [0u8; MAX_CONTEXT_SIZE + 1];
    assert_eq!(
        secret.sign_ctx(b"msg", &oversized),
        Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidContext
        ))
    );
}

#[test]
fn sign_ph_rejects_oversized_context() {
    let secret = Ed25519PrivateKey::from_bytes([1u8; SECRET_KEY_SIZE]);
    let ph = prehash(b"msg");
    let oversized = [0u8; MAX_CONTEXT_SIZE + 1];
    assert_eq!(
        secret.sign_ph(&ph, &oversized),
        Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidContext
        ))
    );
}

fn craft_forged_small_order_pk_sig_dom2(
    small_pk: &Ed25519PublicKey,
    phflag: u8,
    context: &[u8],
) -> (Ed25519Signature, [u8; PREHASH_SIZE]) {
    let mut s = [0u8; 32];
    s[0] = 1;
    let r_bytes = ge::BASE_COMPRESSED;
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s);

    for ctr in 0u32..1024 {
        let mut msg = [0u8; PREHASH_SIZE];
        msg[..4].copy_from_slice(&ctr.to_le_bytes());
        let k = sc::reduce_wide(&sha512_dom2(
            Some((phflag, context)),
            &[&r_bytes, small_pk.as_bytes(), &msg],
        ));
        if k[0] & 7 == 0 {
            return (Ed25519Signature::from_bytes(sig), msg);
        }
    }
    panic!("failed to find k divisible by 8");
}

#[test]
fn verify_ctx_and_ph_strict_reject_small_order_and_non_canonical() {
    let secret = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let valid_pk = secret.public_key();
    let honest_a = clamped_scalar_from_secret(&secret);
    let ctx = b"strict-dom2";

    // All 8 small-order public keys pass non-strict verify_ctx / verify_ph with
    // crafted signatures, yet MUST be rejected by verify_ctx_strict / verify_ph_strict.
    for &(hex, _) in &SMALL_ORDER_POINTS {
        let small_pk = Ed25519PublicKey::from_bytes(to32(hex));

        let (forged_ctx_sig, forged_ctx_msg) =
            craft_forged_small_order_pk_sig_dom2(&small_pk, 0, ctx);
        assert_eq!(
            small_pk.verify_ctx(&forged_ctx_msg, ctx, &forged_ctx_sig),
            Ok(())
        );
        assert_eq!(
            small_pk.verify_ctx_strict(&forged_ctx_msg, ctx, &forged_ctx_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        let (forged_ph_sig, forged_ph) = craft_forged_small_order_pk_sig_dom2(&small_pk, 1, ctx);
        assert_eq!(small_pk.verify_ph(&forged_ph, ctx, &forged_ph_sig), Ok(()));
        assert_eq!(
            small_pk.verify_ph_strict(&forged_ph, ctx, &forged_ph_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // Small-order R = identity with an honest prime-order key passes non-strict
    // verify_ctx / verify_ph when S = k * a mod L, yet fails strict variants.
    let id_r = to32(SMALL_ORDER_POINTS[0].0);
    let msg = b"small-order-r";
    let ph = prehash(msg);

    let k_ctx = sc::reduce_wide(&sha512_dom2(
        Some((0, ctx)),
        &[&id_r, valid_pk.as_bytes(), msg],
    ));
    let s_ctx = sc::muladd(&k_ctx, &honest_a, &[0u8; 32]);
    let mut id_r_ctx_sig_bytes = [0u8; SIGNATURE_SIZE];
    id_r_ctx_sig_bytes[..32].copy_from_slice(&id_r);
    id_r_ctx_sig_bytes[32..].copy_from_slice(&s_ctx);
    let id_r_ctx_sig = Ed25519Signature::from_bytes(id_r_ctx_sig_bytes);
    assert_eq!(valid_pk.verify_ctx(msg, ctx, &id_r_ctx_sig), Ok(()));
    assert_eq!(
        valid_pk.verify_ctx_strict(msg, ctx, &id_r_ctx_sig),
        Err(CryptoError::AuthenticationFailed)
    );

    let k_ph = sc::reduce_wide(&sha512_dom2(
        Some((1, ctx)),
        &[&id_r, valid_pk.as_bytes(), &ph],
    ));
    let s_ph = sc::muladd(&k_ph, &honest_a, &[0u8; 32]);
    let mut id_r_ph_sig_bytes = [0u8; SIGNATURE_SIZE];
    id_r_ph_sig_bytes[..32].copy_from_slice(&id_r);
    id_r_ph_sig_bytes[32..].copy_from_slice(&s_ph);
    let id_r_ph_sig = Ed25519Signature::from_bytes(id_r_ph_sig_bytes);
    assert_eq!(valid_pk.verify_ph(&ph, ctx, &id_r_ph_sig), Ok(()));
    assert_eq!(
        valid_pk.verify_ph_strict(&ph, ctx, &id_r_ph_sig),
        Err(CryptoError::AuthenticationFailed)
    );

    // Non-canonical y >= p (y = p + 1 aliasing identity O) and -0 rejected by
    // strict variants in both public key and R positions. For R, S = k * a mod L
    // satisfies [S]B == O + [k]A under non-canonical decoding so rejection
    // isolates canonical-R enforcement.
    let mut noncanon_id = [0xffu8; 32];
    noncanon_id[0] = 0xee;
    noncanon_id[31] = 0x7f;

    let mut neg_zero = [0u8; 32];
    neg_zero[0] = 1;
    neg_zero[31] = 0x80;

    let valid_ctx_sig = secret.sign_ctx(msg, ctx).unwrap();
    let valid_ph_sig = secret.sign_ph(&ph, ctx).unwrap();

    for bad_enc in [noncanon_id, neg_zero] {
        let bad_pk = Ed25519PublicKey::from_bytes(bad_enc);
        let (forged_ctx_sig, forged_ctx_msg) =
            craft_forged_small_order_pk_sig_dom2(&bad_pk, 0, ctx);
        assert_eq!(
            bad_pk.verify_ctx(&forged_ctx_msg, ctx, &forged_ctx_sig),
            Ok(())
        );
        assert_eq!(
            bad_pk.verify_ctx_strict(&forged_ctx_msg, ctx, &forged_ctx_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        let (forged_ph_sig, forged_ph) = craft_forged_small_order_pk_sig_dom2(&bad_pk, 1, ctx);
        assert_eq!(bad_pk.verify_ph(&forged_ph, ctx, &forged_ph_sig), Ok(()));
        assert_eq!(
            bad_pk.verify_ph_strict(&forged_ph, ctx, &forged_ph_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        let k_r_ctx = sc::reduce_wide(&sha512_dom2(
            Some((0, ctx)),
            &[&bad_enc, valid_pk.as_bytes(), msg],
        ));
        let s_r_ctx = sc::muladd(&k_r_ctx, &honest_a, &[0u8; 32]);
        let mut bad_r_ctx_bytes = [0u8; SIGNATURE_SIZE];
        bad_r_ctx_bytes[..32].copy_from_slice(&bad_enc);
        bad_r_ctx_bytes[32..].copy_from_slice(&s_r_ctx);
        let bad_r_ctx = Ed25519Signature::from_bytes(bad_r_ctx_bytes);
        assert_eq!(
            valid_pk.verify_ctx_strict(msg, ctx, &bad_r_ctx),
            Err(CryptoError::AuthenticationFailed)
        );

        let k_r_ph = sc::reduce_wide(&sha512_dom2(
            Some((1, ctx)),
            &[&bad_enc, valid_pk.as_bytes(), &ph],
        ));
        let s_r_ph = sc::muladd(&k_r_ph, &honest_a, &[0u8; 32]);
        let mut bad_r_ph_bytes = [0u8; SIGNATURE_SIZE];
        bad_r_ph_bytes[..32].copy_from_slice(&bad_enc);
        bad_r_ph_bytes[32..].copy_from_slice(&s_r_ph);
        let bad_r_ph = Ed25519Signature::from_bytes(bad_r_ph_bytes);
        assert_eq!(
            valid_pk.verify_ph_strict(&ph, ctx, &bad_r_ph),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // Non-canonical S == L rejected.
    let mut bad_s_ctx_bytes = valid_ctx_sig.to_bytes();
    bad_s_ctx_bytes[32..].copy_from_slice(&sc::L);
    let bad_s_ctx = Ed25519Signature::from_bytes(bad_s_ctx_bytes);
    assert_eq!(
        valid_pk.verify_ctx(msg, ctx, &bad_s_ctx),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        valid_pk.verify_ctx_strict(msg, ctx, &bad_s_ctx),
        Err(CryptoError::AuthenticationFailed)
    );

    let mut bad_s_ph_bytes = valid_ph_sig.to_bytes();
    bad_s_ph_bytes[32..].copy_from_slice(&sc::L);
    let bad_s_ph = Ed25519Signature::from_bytes(bad_s_ph_bytes);
    assert_eq!(
        valid_pk.verify_ph(&ph, ctx, &bad_s_ph),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        valid_pk.verify_ph_strict(&ph, ctx, &bad_s_ph),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn key_and_signature_conversions_and_generate() {
    let mut rng = TestRng::new(0x0ed2_5519);
    let sk = Ed25519PrivateKey::generate(&mut rng).unwrap();
    let pk = sk.public_key();
    let msg = b"ed25519 key type roundtrip";
    let sig = sk.sign(msg);

    assert_eq!(
        Ed25519PrivateKey::from_slice(sk.to_bytes().as_slice()).unwrap(),
        sk
    );
    assert_eq!(Ed25519PublicKey::from_slice(pk.as_bytes()).unwrap(), pk);
    assert_eq!(Ed25519Signature::from_slice(sig.as_bytes()).unwrap(), sig);
    assert_eq!(pk.verify_strict(msg, &sig), Ok(()));

    for bad_len in [0usize, 31, 33] {
        let buf = alloc::vec![0u8; bad_len];
        assert_eq!(
            Ed25519PrivateKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "32",
                actual: bad_len,
            })
        );
        assert_eq!(
            Ed25519PublicKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "32",
                actual: bad_len,
            })
        );
    }

    for bad_len in [0usize, 63, 65] {
        let buf = alloc::vec![0u8; bad_len];
        assert_eq!(
            Ed25519Signature::from_slice(&buf),
            Err(CryptoError::InvalidLength)
        );
    }
}

#[test]
fn private_key_debug_is_redacted_and_zeroize_clears_bytes() {
    assert_eq!(core::mem::size_of::<Ed25519PrivateKey>(), SECRET_KEY_SIZE);
    assert_eq!(core::mem::size_of::<Ed25519PublicKey>(), PUBLIC_KEY_SIZE);
    assert_eq!(core::mem::size_of::<Ed25519Signature>(), SIGNATURE_SIZE);
    assert!(core::mem::needs_drop::<Ed25519PrivateKey>());

    let raw = [0x6du8; SECRET_KEY_SIZE];
    let mut sk = Ed25519PrivateKey::from_bytes(raw);
    let sk_clone = sk.clone();
    assert_eq!(sk, sk_clone);
    assert_eq!(*sk.to_bytes(), raw);

    assert_eq!(format!("{sk:?}"), "Ed25519PrivateKey { .. }");
    assert_eq!(format!("{sk:#?}"), "Ed25519PrivateKey { .. }");

    let pk = sk.public_key();
    assert_eq!(
        format!("{pk:?}"),
        format!("Ed25519PublicKey({})", hex_str(pk.as_bytes()))
    );

    sk.zeroize_secrets();
    assert_eq!(sk.0, [0u8; SECRET_KEY_SIZE]);
    assert_ne!(sk, sk_clone);
}

// x25519-x86_64.pl fe51 helpers vs the portable radix-2^51 arithmetic.
#[cfg(crown_x86_64_asm_exp)]
mod asm_tests {
    use super::asm;
    use super::fe;

    fn sample(n: u64) -> fe::Fe {
        // deterministic pseudo-random canonical field element
        let mut s = [0u8; 32];
        let mut x = n.wrapping_mul(0x9e3779b97f4a7c15);
        for b in s.iter_mut() {
            x = x.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(0x51);
            *b = (x >> 24) as u8;
        }
        s[31] &= 0x7f;
        fe::from_bytes(&s)
    }

    #[test]
    fn fe51_mul_matches_portable() {
        for n in 1..8 {
            let a = sample(n);
            let b = sample(n * 7 + 1);
            let got = asm::fe51_mul(&a, &b);
            let want = fe::mul(&a, &b);
            assert_eq!(got, want, "n={n}");
        }
    }

    #[test]
    fn fe51_sqr_matches_portable() {
        for n in 1..8 {
            let a = sample(n * 3 + 2);
            let got = asm::fe51_sqr(&a);
            let want = fe::sq(&a);
            assert_eq!(got, want, "n={n}");
        }
    }

    #[test]
    fn fe51_mul121666_matches_portable() {
        for n in 1..8 {
            let a = sample(n * 5 + 3);
            let got = asm::fe51_mul121666(&a);
            let want = fe::mul(&a, &[121666, 0, 0, 0, 0]);
            assert_eq!(got, want, "n={n}");
        }
    }

    // fe64 helpers: operands live in [0, 2^256) with partial reduction; the
    // tobytes output must equal the fully reduced product mod 2^255-19.
    #[test]
    fn fe64_small_known_values() {
        let two = [2u64, 0, 0, 0];
        let five = [5u64, 0, 0, 0];
        let seven = [7u64, 0, 0, 0];

        let prod = asm::fe64_mul(&five, &seven);
        assert_eq!(asm::fe64_tobytes(&prod)[0], 35, "5*7");

        let sum = asm::fe64_add(&five, &seven);
        assert_eq!(asm::fe64_tobytes(&sum)[0], 12, "5+7");

        let diff = asm::fe64_sub(&seven, &five);
        assert_eq!(asm::fe64_tobytes(&diff)[0], 2, "7-5");

        let sq = asm::fe64_sqr(&two);
        assert_eq!(asm::fe64_tobytes(&sq)[0], 4, "2^2");

        // 5 * 121666 stays far below 2^255-19, so tobytes passes it through.
        let m = asm::fe64_mul121666(&five);
        assert_eq!(
            u64::from_le_bytes(asm::fe64_tobytes(&m)[..8].try_into().unwrap()),
            5 * 121666
        );
    }

    #[test]
    fn fe64_ops_match_bigint_reference() {
        let modulus = {
            // 2^255 - 19 as big-endian bytes for Bn: 0x7fff..ffed.
            let mut m = [0xffu8; 32];
            m[0] = 0x7f;
            m[31] = 0xed;
            m
        };
        let p = crate::internal::bn::Bn::from_be_bytes(&modulus);
        let fe64_bytes = |x: u64| {
            let mut v = [0u8; 32];
            v[..8].copy_from_slice(&x.to_le_bytes());
            v
        };

        for n in 1..6u64 {
            let mut a_raw = [0u64; 4];
            let mut b_raw = [0u64; 4];
            let mut x = n.wrapping_mul(0x9e3779b97f4a7c15) | 1;
            for limb in a_raw.iter_mut().chain(b_raw.iter_mut()) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *limb = x;
            }
            // keep operands below 2^255 so the sub expectation stays
            // representable without an extra reduction
            a_raw[3] &= 0x7fff_ffff_ffff_ffff;
            b_raw[3] &= 0x7fff_ffff_ffff_ffff;

            // fe64 limbs are little-endian; reverse into a big-endian
            // byte string for Bn.
            let fe64_be = |limbs: &[u64; 4]| {
                let mut v = [0u8; 32];
                for i in 0..4 {
                    v[i * 8..i * 8 + 8].copy_from_slice(&limbs[i].to_le_bytes());
                }
                v.reverse();
                v
            };
            let a = crate::internal::bn::Bn::from_be_bytes(&fe64_be(&a_raw));
            let b = crate::internal::bn::Bn::from_be_bytes(&fe64_be(&b_raw));

            // fe64_tobytes emits little-endian bytes; Bn serializes big-endian.
            let be_bytes = |v: &crate::internal::bn::Bn| {
                let mut b = v.to_be_bytes_padded(32).unwrap();
                b.reverse();
                b
            };

            let prod = asm::fe64_mul(&a_raw, &b_raw);
            let encoded = asm::fe64_tobytes(&prod);
            let want = a.mul(&b).modulus(&p);
            assert_eq!(encoded.to_vec(), be_bytes(&want), "mul n={n}");

            let sum = asm::fe64_add(&a_raw, &b_raw);
            let encoded = asm::fe64_tobytes(&sum);
            let want = a.add(&b).modulus(&p);
            assert_eq!(encoded.to_vec(), be_bytes(&want), "add n={n}");

            let diff = asm::fe64_sub(&a_raw, &b_raw);
            let encoded = asm::fe64_tobytes(&diff);
            let want = if a.lt(&b) {
                a.add(&p).sub(&b).unwrap()
            } else {
                a.sub(&b).unwrap()
            };
            assert_eq!(encoded.to_vec(), be_bytes(&want), "sub n={n}");
        }
        let _ = fe64_bytes;
    }

    #[test]
    fn fe64_eligible_runs() {
        // Just exercises the CPUID probe; either answer is valid.
        let _ = asm::fe64_eligible();
    }
}

/// Mixed-order `A = [a]B + T_2` must agree with `verify_strict` for every
/// random batch weight. Reducing `z*k` mod `L` flips the order-2 component
/// whenever `z*k` and `z*k mod L` have different parity (`L` is odd), so a
/// mod-`L` batch both accepts forgeries and rejects valid signatures about
/// half the time.
#[test]
fn verify_batch_matches_verify_strict_on_mixed_order_torsion() {
    let t2 = ge::from_bytes_canonical(&to32(SMALL_ORDER_POINTS[1].0)).unwrap();
    let mut acc = ge::P3::identity();
    acc = ge::add(&acc, &t2);
    assert!(!acc.is_identity());
    acc = ge::add(&acc, &t2);
    assert!(acc.is_identity(), "T_2 must have order 2");

    let secret = Ed25519PrivateKey::from_bytes(to32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let a_scalar = clamped_scalar_from_secret(&secret);
    let mixed_a = ge::add(&ge::scalarmult_base(&a_scalar), &t2);
    assert!(!mixed_a.is_small_order());
    let mixed_pk = Ed25519PublicKey::from_bytes(ge::to_bytes(&mixed_a));

    let mut r_scalar = [0u8; 32];
    r_scalar[0] = 9;
    let r_pt = ge::scalarmult_base(&r_scalar);
    assert!(!r_pt.is_small_order());
    let r_bytes = ge::to_bytes(&r_pt);

    let mut valid = None;
    let mut forged = None;
    let mut valid_b = None;
    for ctr in 0u32..4096 {
        let msg = ctr.to_le_bytes();
        let k = sc::reduce_wide(&sha512(&[&r_bytes, mixed_pk.as_bytes(), &msg]));
        let s = sc::muladd(&k, &a_scalar, &r_scalar);
        let mut sig_bytes = [0u8; SIGNATURE_SIZE];
        sig_bytes[..32].copy_from_slice(&r_bytes);
        sig_bytes[32..].copy_from_slice(&s);
        let sig = Ed25519Signature::from_bytes(sig_bytes);
        if k[0] & 1 == 0 {
            assert_eq!(mixed_pk.verify_strict(&msg, &sig), Ok(()));
            if valid.is_none() {
                valid = Some((sig, msg));
            } else if valid_b.is_none() && valid.as_ref().is_some_and(|(_, seen)| *seen != msg) {
                valid_b = Some((sig, msg));
            }
        } else if forged.is_none() {
            assert_eq!(
                mixed_pk.verify_strict(&msg, &sig),
                Err(CryptoError::AuthenticationFailed)
            );
            forged = Some((sig, msg));
        }
        if valid.is_some() && valid_b.is_some() && forged.is_some() {
            break;
        }
    }
    let (valid_sig, valid_msg) = valid.expect("even k");
    let (valid_sig_b, valid_msg_b) = valid_b.expect("second even k");
    let (forged_sig, forged_msg) = forged.expect("odd k");

    let honest = Ed25519PrivateKey::from_bytes(to32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let honest_pk = honest.public_key();
    let honest_msg = b"batch companion";
    let honest_sig = honest.sign(honest_msg);

    let batches: [&[(&Ed25519PublicKey, &Ed25519Signature, &[u8])]; 4] = [
        &[
            (&honest_pk, &honest_sig, honest_msg.as_slice()),
            (&mixed_pk, &valid_sig, valid_msg.as_slice()),
        ],
        &[
            (&mixed_pk, &valid_sig, valid_msg.as_slice()),
            (&mixed_pk, &valid_sig_b, valid_msg_b.as_slice()),
        ],
        &[
            (&honest_pk, &honest_sig, honest_msg.as_slice()),
            (&mixed_pk, &forged_sig, forged_msg.as_slice()),
        ],
        &[
            (&mixed_pk, &valid_sig, valid_msg.as_slice()),
            (&mixed_pk, &forged_sig, forged_msg.as_slice()),
        ],
    ];
    let expect_ok = [true, true, false, false];

    for seed in 0..24u64 {
        for (batch, ok) in batches.iter().zip(expect_ok) {
            let mut rng = TestRng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x0ed2_5519);
            let got = verify_batch(batch, &mut rng);
            let strict_ok = batch
                .iter()
                .all(|(pk, sig, msg)| pk.verify_strict(msg, sig).is_ok());
            assert_eq!(ok, strict_ok);
            if strict_ok {
                assert_eq!(got, Ok(()), "seed {seed} valid mixed-order batch");
            } else {
                assert_eq!(
                    got,
                    Err(CryptoError::AuthenticationFailed),
                    "seed {seed} forged mixed-order batch"
                );
            }
        }
    }
}
