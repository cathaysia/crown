//! Integration tests verifying `crown`'s 3-tier public API hierarchy:
//!
//! 1. Top-level recommended shortcuts (`crown::aead`, `crown::hash`, `crown::mac`,
//!    `crown::kdf`, `crown::rng`, `crown::password`, `crown::pki`, `crown::envelope`)
//! 2. Explicit `crown::hazmat::*` low-level / misuse-prone tier and `*HazmatExt` traits
//! 3. Opt-in `#[cfg(feature = "legacy")] crown::legacy::*` tier and `*LegacyExt` traits

use crown::aead::Aead;
use crown::core::{ExtendableOutput, Update, XofReader};
#[cfg(all(
    feature = "std",
    any(feature = "password", all(feature = "legacy", feature = "asymmetric"))
))]
use crown::envelope::EvpAeadCipher;
use crown::error::CryptoError;
#[cfg(any(
    all(feature = "std", feature = "asymmetric", feature = "password"),
    all(feature = "legacy", feature = "std", feature = "asymmetric")
))]
use crown::hazmat::block::BlockCipher;
#[cfg(any(
    all(feature = "std", feature = "asymmetric", feature = "password"),
    all(feature = "legacy", feature = "std", feature = "asymmetric")
))]
use crown::hazmat::stream::StreamCipher;
#[cfg(feature = "alloc")]
use crown::mac::Mac;

fn assert_aead_roundtrip_and_tamper<const N: usize, C: Aead<N>>(
    cipher: &C,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) {
    let mut ct = plaintext.to_vec();
    let tag = cipher
        .seal_in_place_separate_tag(&mut ct, nonce, aad)
        .unwrap();
    assert_ne!(ct.as_slice(), plaintext);

    // Tampered tag against genuine ciphertext must fail authentication.
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    let mut bad_tag_buf = ct.clone();
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut bad_tag_buf, &bad_tag, nonce, aad),
        Err(CryptoError::AuthenticationFailed)
    );

    // Wrong AAD against genuine ciphertext + tag must fail authentication.
    let mut wrong_aad_buf = ct.clone();
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut wrong_aad_buf, &tag, nonce, b"wrong-aad"),
        Err(CryptoError::AuthenticationFailed)
    );

    // Tampered ciphertext byte must fail authentication.
    let mut bad_ct_buf = ct.clone();
    bad_ct_buf[0] ^= 0x80;
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut bad_ct_buf, &tag, nonce, aad),
        Err(CryptoError::AuthenticationFailed)
    );

    // Genuine ciphertext + tag + AAD decrypts cleanly.
    cipher
        .open_in_place_separate_tag(&mut ct, &tag, nonce, aad)
        .unwrap();
    assert_eq!(ct.as_slice(), plaintext);
}

#[cfg(all(
    feature = "std",
    any(feature = "password", all(feature = "legacy", feature = "asymmetric"))
))]
fn assert_evp_aead_roundtrip_and_tamper(
    cipher: &EvpAeadCipher,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) {
    let mut ct = plaintext.to_vec();
    let tag = cipher
        .seal_in_place_separate_tag(&mut ct, nonce, aad)
        .unwrap();
    assert_ne!(ct.as_slice(), plaintext);

    let mut bad_tag = tag.clone();
    bad_tag[0] ^= 0x01;
    let mut tampered = ct.clone();
    assert_eq!(
        cipher.open_in_place_separate_tag(&mut tampered, &bad_tag, nonce, aad),
        Err(CryptoError::AuthenticationFailed)
    );

    cipher
        .open_in_place_separate_tag(&mut ct, &tag, nonce, aad)
        .unwrap();
    assert_eq!(ct.as_slice(), plaintext);
}

#[cfg(any(
    all(feature = "std", feature = "asymmetric", feature = "password"),
    all(feature = "legacy", feature = "std", feature = "asymmetric")
))]
fn assert_block_roundtrip(cipher: &impl BlockCipher, expected_bs: usize) {
    assert_eq!(cipher.block_size(), expected_bs);
    let pt: Vec<u8> = (0..expected_bs)
        .map(|i| (i as u8).wrapping_mul(19) ^ 0x5A)
        .collect();
    let mut buf = pt.clone();
    cipher.encrypt_block(&mut buf).unwrap();
    assert_ne!(buf, pt);
    cipher.decrypt_block(&mut buf).unwrap();
    assert_eq!(buf, pt);
}

#[cfg(any(
    all(feature = "std", feature = "asymmetric", feature = "password"),
    all(feature = "legacy", feature = "std", feature = "asymmetric")
))]
fn assert_stream_roundtrip<S: StreamCipher>(mut enc: S, mut dec: S) {
    let pt = *b"stream-roundtrip";
    let mut buf = pt;
    enc.apply_keystream(&mut buf).unwrap();
    assert_ne!(buf, pt);
    dec.apply_keystream(&mut buf).unwrap();
    assert_eq!(buf, pt);
}

#[cfg(feature = "alloc")]
fn assert_mac_verify_and_reject<const N: usize, M: Mac<N>>(make: impl Fn() -> M, msg: &[u8]) {
    let mut mac = make();
    mac.update(msg);
    let tag = mac.finalize();
    assert_ne!(tag, [0u8; N]);

    let mut mac_ok = make();
    mac_ok.update(msg);
    mac_ok.verify(&tag).unwrap();

    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    let mut mac_bad = make();
    mac_bad.update(msg);
    assert_eq!(
        mac_bad.verify(&bad_tag),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn top_level_aead_shortcuts() {
    use crown::aead::{
        AesGcm, AesGcmSiv, AesSiv, AsconAead128, ChaCha20Poly1305, XChaCha20Poly1305,
    };

    let key16 = [0x11u8; 16];
    let key32 = [0x22u8; 32];
    let nonce12 = [0x33u8; 12];
    let nonce16 = [0x44u8; 16];
    let nonce24 = [0x55u8; 24];
    let aad = b"crown-api-hierarchy";
    let plaintext = b"recommended top-level AEAD";

    assert_aead_roundtrip_and_tamper(&AesGcm::new(&key16).unwrap(), &nonce12, aad, plaintext);
    assert_aead_roundtrip_and_tamper(
        &ChaCha20Poly1305::new(&key32).unwrap(),
        &nonce12,
        aad,
        plaintext,
    );
    assert_aead_roundtrip_and_tamper(
        &XChaCha20Poly1305::new(&key32).unwrap(),
        &nonce24,
        aad,
        plaintext,
    );
    assert_aead_roundtrip_and_tamper(&AesGcmSiv::new(&key16).unwrap(), &nonce12, aad, plaintext);
    assert_aead_roundtrip_and_tamper(&AsconAead128::new(&key16), &nonce16, aad, plaintext);

    // AesSiv uses a multi-AAD slice API rather than the fixed-nonce Aead trait.
    let siv = AesSiv::new(&key32).unwrap();
    let mut ct = plaintext.to_vec();
    let tag = siv.seal_in_place(&mut ct, &[aad]).unwrap();
    assert_ne!(ct.as_slice(), plaintext);
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    let mut tampered = ct.clone();
    assert_eq!(
        siv.open_in_place(&mut tampered, &bad_tag, &[aad]),
        Err(CryptoError::AuthenticationFailed)
    );
    siv.open_in_place(&mut ct, &tag, &[aad]).unwrap();
    assert_eq!(ct.as_slice(), plaintext);
}

#[test]
fn top_level_hash_shortcuts() {
    use crown::hash::{
        sha3, Blake2b, Blake2s, Hash, Sha224, Sha256, Sha3, Sha384, Sha3_224, Sha3_256, Sha3_384,
        Sha3_512, Sha512, Sha512_224, Sha512_256, Shake, ShakeReader, Sm3,
    };

    let input = b"abc";

    // Independent NIST FIPS 180-4 / FIPS 202 / RFC 7693 / GB/T 32905 known-answer vectors for "abc".
    assert_eq!(
        hex::encode(Sha256::new().chain(input).finalize()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex::encode(Sha224::new().chain(input).finalize()),
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
    );
    assert_eq!(
        hex::encode(Sha384::new().chain(input).finalize()),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        hex::encode(Sha512::new().chain(input).finalize()),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        hex::encode(Sha512_224::new().chain(input).finalize()),
        "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
    );
    assert_eq!(
        hex::encode(Sha512_256::new().chain(input).finalize()),
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
    );
    assert_eq!(
        hex::encode(Sha3_224::new().chain(input).finalize()),
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"
    );
    assert_eq!(
        hex::encode(Sha3_256::new().chain(input).finalize()),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        hex::encode(Sha3_384::new().chain(input).finalize()),
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
         98d88cea927ac7f539f1edf228376d25"
    );
    assert_eq!(
        hex::encode(Sha3_512::new().chain(input).finalize()),
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
         10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    );

    let generic_sha3: Sha3<32> = sha3::new256().chain(input);
    assert_eq!(
        hex::encode(generic_sha3.finalize()),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );

    // FIPS 202 SHAKE256("abc", 32 bytes)
    let mut shake: Shake<64> = sha3::new_shake256();
    shake.update(input);
    let mut reader: ShakeReader = shake.finalize_xof();
    let xof_out: [u8; 32] = reader.squeeze_array();
    assert_eq!(
        hex::encode(xof_out),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
    );

    // RFC 7693 BLAKE2b-512("abc") & BLAKE2s-256("abc")
    let mut b2b = Blake2b::<64>::new(None).unwrap();
    b2b.update(input);
    assert_eq!(
        hex::encode(b2b.finalize()),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
         7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
    );

    let mut b2s = Blake2s::<32>::new(None).unwrap();
    b2s.update(input);
    assert_eq!(
        hex::encode(b2s.finalize()),
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );

    // GB/T 32905 SM3("abc")
    assert_eq!(
        hex::encode(Sm3::new().chain(input).finalize()),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    );
}

#[cfg(feature = "alloc")]
#[test]
fn top_level_mac_and_kdf_shortcuts() {
    use crown::hash::Sha256;
    use crown::hazmat::block::aes::Aes;
    use crown::kdf::{Hkdf, HkdfStream};
    use crown::mac::{Cmac, Kmac128, Kmac256, HMAC};

    let key = [0x42u8; 16];
    let msg = b"authenticate me";

    assert_mac_verify_and_reject(|| HMAC::new(Sha256::new, &key), msg);
    assert_mac_verify_and_reject(
        || Cmac::<Aes, 16>::new(Aes::new(&key).unwrap()).unwrap(),
        msg,
    );

    // KMAC128 & KMAC256 verify + tampered-tag rejection
    let mut k128 = Kmac128::new(&key, b"ctx").unwrap();
    k128.update(msg);
    let t128 = k128.finalize_array::<32>();
    assert_ne!(t128, [0u8; 32]);
    let mut k128_v = Kmac128::new(&key, b"ctx").unwrap();
    k128_v.update(msg);
    k128_v.verify(&t128).unwrap();
    let mut bad128 = t128;
    bad128[0] ^= 0x01;
    let mut k128_bad = Kmac128::new(&key, b"ctx").unwrap();
    k128_bad.update(msg);
    assert_eq!(
        k128_bad.verify(&bad128),
        Err(CryptoError::AuthenticationFailed)
    );

    let mut k256 = Kmac256::new(&key, b"ctx").unwrap();
    k256.update(msg);
    let t256 = k256.finalize_array::<32>();
    assert_ne!(t256, [0u8; 32]);
    assert_ne!(t128, t256);
    let mut k256_v = Kmac256::new(&key, b"ctx").unwrap();
    k256_v.update(msg);
    k256_v.verify(&t256).unwrap();
    let mut bad256 = t256;
    bad256[0] ^= 0x01;
    let mut k256_bad = Kmac256::new(&key, b"ctx").unwrap();
    k256_bad.update(msg);
    assert_eq!(
        k256_bad.verify(&bad256),
        Err(CryptoError::AuthenticationFailed)
    );

    // HKDF RFC 5869 Appendix A.1 Test Case 1 (SHA-256) + streaming parity
    let ikm = [0x0bu8; 22];
    let salt = hex::decode("000102030405060708090a0b0c").unwrap();
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
    let expected_okm =
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";

    let hkdf = Hkdf::new(Sha256::new, &ikm, &salt);
    let mut okm1 = [0u8; 42];
    hkdf.expand(&info, &mut okm1).unwrap();
    assert_eq!(hex::encode(okm1), expected_okm);

    let mut stream: HkdfStream<'_, 32, Sha256> =
        Hkdf::new(Sha256::new, &ikm, &salt).into_stream(&info);
    let mut okm2 = [0u8; 42];
    stream.fill(&mut okm2[..17]).unwrap();
    stream.fill(&mut okm2[17..]).unwrap();
    assert_eq!(okm1, okm2);
}

#[cfg(all(feature = "std", feature = "password", feature = "pki"))]
#[test]
fn top_level_rng_password_pki_and_envelope() {
    use crown::envelope::{EvpAeadCipher, EvpHash, EvpMac, EvpXof, HashFactory, HmacFactory};
    use crown::hash::{sha256, sha3, Sha256};
    use crown::hazmat::block::aes::Aes;
    use crown::mac::{Cmac, HMAC};
    use crown::password::{argon2, bcrypt, pbkdf2, scrypt};
    use crown::pki::{asn1, cmp, cms, crmf, ocsp, pkcs12, pkcs7, ts, x509};
    use crown::rng::{drbg, CryptoRng, HashDrbg, HmacDrbg, OsRng};

    // OsRng: both trait and inherent paths overwrite distinct sentinel buffers
    const SENTINEL: u8 = 0xA5;
    let mut os = OsRng;
    let mut r1 = [SENTINEL; 32];
    let mut r2 = [SENTINEL; 32];
    CryptoRng::try_fill_bytes(&mut os, &mut r1).unwrap();
    os.try_fill_bytes(&mut r2).unwrap();
    assert_ne!(r1, [SENTINEL; 32]);
    assert_ne!(r2, [SENTINEL; 32]);
    assert_ne!(r1, r2);

    // DRBG re-export type identity + distinct outputs across calls & algorithms
    let entropy = [0x01u8; 32];
    let nonce = [0x02u8; 16];
    let mut h1: HashDrbg = drbg::HashDrbg::new(&entropy, &nonce, b"p");
    let mut h2 = HashDrbg::new(&entropy, &nonce, b"p");
    let (mut h_out1, mut h_out2, mut h_next) = ([0xAAu8; 32], [0x55u8; 32], [0xAAu8; 32]);
    h1.generate(&mut h_out1, b"").unwrap();
    h2.generate(&mut h_out2, b"").unwrap();
    h1.generate(&mut h_next, b"").unwrap();
    assert_eq!(h_out1, h_out2);
    assert_ne!(h_out1, [0xAAu8; 32]);
    assert_ne!(h_out1, h_next);

    let mut m1: HmacDrbg = drbg::HmacDrbg::new(&entropy, &nonce, b"p");
    let mut m2 = HmacDrbg::new(&entropy, &nonce, b"p");
    let (mut m_out1, mut m_out2) = ([0xAAu8; 32], [0x55u8; 32]);
    m1.generate(&mut m_out1, b"").unwrap();
    m2.generate(&mut m_out2, b"").unwrap();
    assert_eq!(m_out1, m_out2);
    assert_ne!(m_out1, [0xAAu8; 32]);
    assert_ne!(m_out1, h_out1);

    // Password hashing: deterministic, non-zero, input-sensitive + bcrypt mismatch rejection
    let a2_a = argon2::id_key(b"pw", b"saltsaltsalt", 1, 64, 1, 32).unwrap();
    let a2_b = argon2::id_key(b"pw2", b"saltsaltsalt", 1, 64, 1, 32).unwrap();
    assert_eq!(a2_a.len(), 32);
    assert_ne!(a2_a, vec![0u8; 32]);
    assert_ne!(a2_a, a2_b);

    // RFC 7914 scrypt("", "", 16, 1, 1, 64)
    let sc = scrypt::key(b"", b"", 16, 1, 1, 64).unwrap();
    assert_eq!(
        hex::encode(sc),
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
         fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
    );

    // RFC 6070-equivalent PBKDF2-HMAC-SHA256("password", "salt", 1, 32)
    let pb = pbkdf2::key::<32, _, _>(b"password", b"salt", 1, 32, Sha256::new);
    assert_eq!(
        hex::encode(pb),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );

    let bc = bcrypt::generate_from_password(b"pw", bcrypt::MIN_COST).unwrap();
    bcrypt::compare_hash_and_password(&bc, b"pw").unwrap();
    assert_eq!(
        bcrypt::compare_hash_and_password(&bc, b"wrong"),
        Err(CryptoError::MismatchedHashAndPassword)
    );

    // PKI namespace, crown::x509 type equivalence, and empty-input error behavior
    let oid = asn1::oid::ObjectIdentifier::new(asn1::oid::OID_SHA256).unwrap();
    assert_eq!(oid.to_dotted_string(), "2.16.840.1.101.3.4.2.1");
    let _: fn(&[u8]) -> crown::error::CryptoResult<crown::x509::Certificate> =
        x509::Certificate::parse;
    assert!(x509::Certificate::parse(&[]).is_err());
    assert!(pkcs7::Pkcs7::parse(&[]).is_err());
    assert!(pkcs12::Pfx::parse(&[]).is_err());
    assert!(cms::ContentInfo::parse(&[]).is_err());
    assert!(ocsp::OcspRequest::parse(&[]).is_err());
    assert!(cmp::PkiMessage::parse(&[]).is_err());
    assert!(crmf::CertReqMessages::parse(&[]).is_err());
    assert!(ts::TimeStampReq::parse(&[]).is_err());

    // Envelope top-level exact byte parity against direct primitives
    let hf: HashFactory = EvpHash::new_sha256;
    let hmf: HmacFactory = EvpHash::new_sha256_hmac;
    let mut eh = hf().unwrap();
    eh.update(b"abc");
    assert_eq!(eh.sum(), sha256::sum256(b"abc"));

    let mut ehm = hmf(b"key").unwrap();
    ehm.update(b"abc");
    let mut direct_hmac = HMAC::new(Sha256::new, b"key");
    direct_hmac.update(b"abc");
    assert_eq!(ehm.sum().as_slice(), direct_hmac.finalize().as_slice());

    let mut exof = EvpXof::new_shake256();
    exof.update(b"abc");
    let xout: [u8; 32] = exof.finalize_xof().squeeze_array();
    assert_eq!(xout.as_slice(), &sha3::sum_shake256(b"abc")[..32]);

    let key16 = [0x11u8; 16];
    let mut emac = EvpMac::new_cmac_aes(&key16).unwrap();
    emac.update(b"abc");
    let mut direct_cmac = Cmac::<Aes, 16>::new(Aes::new(&key16).unwrap()).unwrap();
    direct_cmac.update(b"abc");
    let cmac_tag = direct_cmac.finalize();
    assert_eq!(emac.finalize().as_slice(), cmac_tag.as_slice());

    let mut bad_cmac = cmac_tag;
    bad_cmac[0] ^= 0x01;
    let mut emac_bad = EvpMac::new_cmac_aes(&key16).unwrap();
    emac_bad.update(b"abc");
    assert_eq!(
        emac_bad.verify(&bad_cmac),
        Err(CryptoError::AuthenticationFailed)
    );

    let eaead = EvpAeadCipher::new_aes_gcm(&key16).unwrap();
    assert_evp_aead_roundtrip_and_tamper(&eaead, &[0x22u8; 12], b"aad", b"hello-evp-gcm");
}

#[cfg(all(feature = "std", feature = "asymmetric", feature = "password"))]
#[test]
fn hazmat_tier_surface_and_extensions() {
    use crown::envelope::{EvpHash, EvpMac};
    use crown::hash::Hash;
    use crown::hazmat::aead::{ccm::Ccm, eax::Eax, ocb3::Ocb3};
    use crown::hazmat::block::{
        aes::Aes, aria::Aria, camellia::Camellia, serpent::Serpent, sm4::Sm4, twofish::Twofish,
        MAX_BLOCK_SIZE,
    };
    use crown::hazmat::dh::{DhParams, DhPrivateKey};
    use crown::hazmat::envelope::{
        aes_key_unwrap, aes_key_wrap, ff1_decrypt_decimal, ff1_encrypt_decimal, EvpAeadHazmatExt,
        EvpBlockCipher, EvpHashHazmatExt, EvpMacHazmatExt, EvpStreamCipher, EvpXts,
    };
    use crown::hazmat::hash::{sha1, Sha1};
    use crown::hazmat::kdf::{
        ikev2kdf, kbkdf, krb5kdf, pkcs12kdf, srtpkdf, sshkdf, sskdf, tls1_prf, x942kdf,
        HashFactory, HmacFactory,
    };
    use crown::hazmat::mac::{gmac::Gmac, poly1305, siphash, Poly1305, SipHash};
    use crown::hazmat::modes::{
        cbc::Cbc, ctr::Ctr, cts::Cts, ff1, kw, xts::Xts, BlockDecryptor, BlockEncryptor,
    };
    use crown::hazmat::padding::{NoPadding, Pkcs7};
    use crown::hazmat::pbes2::{pbes2_decrypt, pbes2_encrypt, HashId, Pbes2Cipher, Pbes2Kdf};
    use crown::hazmat::stream::{chacha20::Chacha20, salsa20::Salsa20};
    use crown::rng::OsRng;

    let key16 = [0x11u8; 16];
    let key32 = [0x22u8; 32];
    let iv16 = [0x33u8; 16];
    let nonce12 = [0x44u8; 12];

    // Block ciphers (encrypt/decrypt round-trip + ciphertext differs)
    const { assert!(MAX_BLOCK_SIZE >= 16) };
    let aes = Aes::new(&key16).unwrap();
    assert_block_roundtrip(&aes, 16);
    assert_block_roundtrip(&Aria::new(&key16).unwrap(), 16);
    assert_block_roundtrip(&Camellia::new(&key16, None).unwrap(), 16);
    assert_block_roundtrip(&Serpent::new(&key16).unwrap(), 16);
    assert_block_roundtrip(&Sm4::new(&key16).unwrap(), 16);
    assert_block_roundtrip(&Twofish::new(&key16).unwrap(), 16);

    // Specialized AEADs (CCM, EAX, OCB3 — both direct and via EvpAeadHazmatExt)
    for cipher in [
        EvpAeadCipher::new_aes_ccm::<16, 12>(&key16).unwrap(),
        EvpAeadCipher::new_aes_eax::<16>(&key16, 12).unwrap(),
        EvpAeadCipher::new_aes_ocb3::<16, 12>(&key16).unwrap(),
    ] {
        assert_evp_aead_roundtrip_and_tamper(&cipher, &nonce12, b"aad", b"hazmat-aead-evp");
    }
    assert_aead_roundtrip_and_tamper(
        &Aes::new(&key16).unwrap().to_ccm::<16, 12>().unwrap(),
        &nonce12,
        b"aad",
        b"ccm-direct!",
    );
    assert_aead_roundtrip_and_tamper(
        &Aes::new(&key16).unwrap().to_eax::<16>(12).unwrap(),
        &nonce12,
        b"aad",
        b"eax-direct!",
    );
    assert_aead_roundtrip_and_tamper(
        &Aes::new(&key16).unwrap().to_ocb3::<16, 12>().unwrap(),
        &nonce12,
        b"aad",
        b"ocb3-direct!",
    );

    // Unauthenticated stream ciphers
    assert_stream_roundtrip(
        Chacha20::new(&key32, &nonce12).unwrap(),
        Chacha20::new(&key32, &nonce12).unwrap(),
    );
    assert_stream_roundtrip(
        Salsa20::new(&key32, &[0u8; 8]).unwrap(),
        Salsa20::new(&key32, &[0u8; 8]).unwrap(),
    );

    // Unauthenticated modes & padding
    let mut cbc_enc = Aes::new(&key16).unwrap().to_cbc_enc(&iv16).unwrap();
    let mut cbc_dec = Aes::new(&key16).unwrap().to_cbc_dec(&iv16).unwrap();
    let mut blk = [0x55u8; 16];
    cbc_enc.encrypt(&mut blk).unwrap();
    assert_ne!(blk, [0x55u8; 16]);
    cbc_dec.decrypt(&mut blk).unwrap();
    assert_eq!(blk, [0x55u8; 16]);

    assert_stream_roundtrip(
        Aes::new(&key16).unwrap().to_ctr(&iv16).unwrap(),
        Aes::new(&key16).unwrap().to_ctr(&iv16).unwrap(),
    );

    let cts = Cts::new(Aes::new(&key16).unwrap(), &iv16).unwrap();
    let ct_cts = cts.encrypt(b"ciphertext-stealing-input").unwrap();
    assert_ne!(ct_cts.as_slice(), b"ciphertext-stealing-input");
    assert_eq!(cts.decrypt(&ct_cts).unwrap(), b"ciphertext-stealing-input");

    let mut xts_key = [0x22u8; 32];
    xts_key[16..].fill(0x99);
    let xts = Xts::<Aes>::new(&xts_key).unwrap();
    let mut xbuf = [0x66u8; 32];
    xts.encrypt(&iv16, &mut xbuf).unwrap();
    assert_ne!(xbuf, [0x66u8; 32]);
    xts.decrypt(&iv16, &mut xbuf).unwrap();
    assert_eq!(xbuf, [0x66u8; 32]);

    let wrapped = kw::key_wrap(&aes, &[0x77u8; 24]).unwrap();
    assert_ne!(wrapped.as_slice(), &[0x77u8; 24]);
    assert_eq!(kw::key_unwrap(&aes, &wrapped).unwrap(), [0x77u8; 24]);
    let mut bad_wrapped = wrapped.clone();
    bad_wrapped[0] ^= 0x01;
    assert_eq!(
        kw::key_unwrap(&aes, &bad_wrapped),
        Err(CryptoError::AuthenticationFailed)
    );
    let wrapped_evp = aes_key_wrap(&key16, &[0x77u8; 24]).unwrap();
    assert_eq!(wrapped_evp, wrapped);
    assert_eq!(aes_key_unwrap(&key16, &wrapped_evp).unwrap(), [0x77u8; 24]);

    let ff1_ct = ff1::ff1_encrypt_decimal(&key16, b"tweak", "0123456789").unwrap();
    assert_ne!(ff1_ct, "0123456789");
    assert_eq!(
        ff1::ff1_decrypt_decimal(&key16, b"tweak", &ff1_ct).unwrap(),
        "0123456789"
    );
    let ff1_evp_ct = ff1_encrypt_decimal(&key16, b"tweak", "0123456789").unwrap();
    assert_eq!(ff1_evp_ct, ff1_ct);
    assert_eq!(
        ff1_decrypt_decimal(&key16, b"tweak", &ff1_evp_ct).unwrap(),
        "0123456789"
    );

    // Hazmat EVP wrappers & Pkcs7 vs NoPadding behavior
    let mut evp_blk = EvpBlockCipher::new_aes_cbc(&key16, &iv16).unwrap();
    evp_blk.set_padding(Box::new(Pkcs7));
    let mut pbuf = b"padded".to_vec();
    evp_blk.encrypt_alloc(&mut pbuf).unwrap();
    assert_ne!(pbuf.as_slice(), b"padded");
    assert_eq!(pbuf.len(), 16);

    let mut raw_dec = EvpBlockCipher::new_aes_cbc(&key16, &iv16).unwrap();
    raw_dec.set_padding(Box::new(NoPadding));
    let mut raw = pbuf.clone();
    assert_eq!(raw_dec.decrypt(&mut raw).unwrap(), 16);
    assert_eq!(&raw[..6], b"padded");
    assert_eq!(&raw[6..], &[10u8; 10]);

    evp_blk.decrypt_alloc(&mut pbuf).unwrap();
    assert_eq!(pbuf, b"padded");

    let mut evp_str = EvpStreamCipher::new_aes_ctr(&key16, &iv16).unwrap();
    let mut sbuf = b"ctr-data".to_vec();
    evp_str.encrypt(&mut sbuf).unwrap();
    assert_ne!(sbuf.as_slice(), b"ctr-data");
    let mut evp_str2 = EvpStreamCipher::new_aes_ctr(&key16, &iv16).unwrap();
    evp_str2.decrypt(&mut sbuf).unwrap();
    assert_eq!(sbuf, b"ctr-data");

    let evp_xts = EvpXts::new_aes_xts(&xts_key).unwrap();
    let mut exbuf = [0x88u8; 32];
    evp_xts.encrypt(&iv16, &mut exbuf).unwrap();
    assert_ne!(exbuf, [0x88u8; 32]);
    evp_xts.decrypt(&iv16, &mut exbuf).unwrap();
    assert_eq!(exbuf, [0x88u8; 32]);

    // SHA-1 (FIPS 180-4 KAT) & hazmat MACs with non-empty payload + EVP parity
    const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
    assert_eq!(hex::encode(Sha1::new().chain(b"abc").finalize()), SHA1_ABC);
    let mut evp_sha1 = EvpHash::new_sha1().unwrap();
    evp_sha1.update(b"abc");
    assert_eq!(hex::encode(evp_sha1.sum()), SHA1_ABC);

    let mut evp_sha1_hmac = EvpHash::new_sha1_hmac(&key16).unwrap();
    evp_sha1_hmac.update(b"abc");
    let mut direct_hmac_sha1 = crown::mac::HMAC::new(sha1::new, &key16);
    direct_hmac_sha1.update(b"abc");
    assert_eq!(
        evp_sha1_hmac.sum().as_slice(),
        Mac::finalize(direct_hmac_sha1).as_slice()
    );

    let mac_msg = b"hazmat-mac-payload";
    let mut g = Gmac::new(Aes::new(&key16).unwrap(), &nonce12).unwrap();
    g.update(mac_msg);
    let g_tag = g.finalize();
    assert_ne!(
        g_tag,
        Gmac::new(Aes::new(&key16).unwrap(), &nonce12)
            .unwrap()
            .finalize()
    );
    let mut eg = EvpMac::new_gmac_aes(&key16, &nonce12).unwrap();
    eg.update(mac_msg);
    assert_eq!(eg.finalize().as_slice(), g_tag.as_slice());

    let mut p = Poly1305::new(&key32);
    p.update(mac_msg);
    let p_tag = p.finalize();
    assert_eq!(p_tag, poly1305::sum(mac_msg, &key32));
    assert_ne!(p_tag, poly1305::sum(b"", &key32));

    let mut sh = SipHash::new(&key16, siphash::TAG_SIZE).unwrap();
    sh.update(mac_msg);
    let sh_tag = sh.finalize_vec();
    let mut esh = EvpMac::new_siphash(&key16, 8).unwrap();
    esh.update(mac_msg);
    assert_eq!(esh.finalize(), sh_tag);
    assert_ne!(sh_tag.as_slice(), siphash::sum(b"", &key16).as_slice());

    // Protocol KDFs & re-exported factories: non-zero + input-sensitive
    let hf: HashFactory = EvpHash::new_sha256;
    let hmf: HmacFactory = EvpHash::new_sha256_hmac;

    let tls_a = tls1_prf::derive(hmf, &key16, b"label-a", 16).unwrap();
    let tls_b = tls1_prf::derive(hmf, &key16, b"label-b", 16).unwrap();
    assert_eq!(tls_a.len(), 16);
    assert_ne!(tls_a, vec![0u8; 16]);
    assert_ne!(tls_a, tls_b);

    let ss_a = sskdf::derive_hmac(hmf, b"salt", &key16, b"info-a", 16).unwrap();
    let ss_b = sskdf::derive_hmac(hmf, b"salt", &key16, b"info-b", 16).unwrap();
    assert_eq!(ss_a.len(), 16);
    assert_ne!(ss_a, vec![0u8; 16]);
    assert_ne!(ss_a, ss_b);

    let fi_a = kbkdf::FixedInput {
        label: b"lbl",
        context: b"ctx-a",
        iv: &[],
        use_l: true,
        use_separator: true,
        r: 32,
    };
    let fi_b = kbkdf::FixedInput {
        context: b"ctx-b",
        ..fi_a
    };
    let kb_a = kbkdf::derive_hmac(hmf, kbkdf::Mode::Counter, &key16, &fi_a, 16).unwrap();
    let kb_b = kbkdf::derive_hmac(hmf, kbkdf::Mode::Counter, &key16, &fi_b, 16).unwrap();
    assert_eq!(kb_a.len(), 16);
    assert_ne!(kb_a, vec![0u8; 16]);
    assert_ne!(kb_a, kb_b);

    let krb_a = krb5kdf::derive(&aes, 16, b"const-a").unwrap();
    let krb_b = krb5kdf::derive(&aes, 16, b"const-b").unwrap();
    assert_eq!(krb_a.len(), 16);
    assert_ne!(krb_a, vec![0u8; 16]);
    assert_ne!(krb_a, krb_b);

    let ssh_a = sshkdf::derive(hf, &key16, b"H", b"sid", sshkdf::SshKdfType::A, 16).unwrap();
    let ssh_b = sshkdf::derive(hf, &key16, b"H", b"sid", sshkdf::SshKdfType::B, 16).unwrap();
    assert_eq!(ssh_a.len(), 16);
    assert_ne!(ssh_a, vec![0u8; 16]);
    assert_ne!(ssh_a, ssh_b);

    let srtp_a = srtpkdf::derive_aes_cm(&key16, &[0u8; 14], &[0u8; 6], 0, 0).unwrap();
    let srtp_b = srtpkdf::derive_aes_cm(&key16, &[0u8; 14], &[0u8; 6], 0, 1).unwrap();
    assert_eq!(srtp_a.len(), 16);
    assert_ne!(srtp_a, vec![0u8; 16]);
    assert_ne!(srtp_a, srtp_b);

    let ike_a = ikev2kdf::dkm(
        hmf,
        &key32,
        &[1u8; 16],
        &[2u8; 16],
        None,
        None,
        Some(&key32),
        32,
    )
    .unwrap();
    let ike_b = ikev2kdf::dkm(
        hmf,
        &key32,
        &[3u8; 16],
        &[2u8; 16],
        None,
        None,
        Some(&key32),
        32,
    )
    .unwrap();
    assert_eq!(ike_a.len(), 32);
    assert_ne!(ike_a, vec![0u8; 32]);
    assert_ne!(ike_a, ike_b);

    let x942_a = x942kdf::derive(
        hf,
        &key16,
        x942kdf::CekAlg::Aes128Wrap,
        b"u1",
        b"",
        b"",
        b"",
        true,
        16,
    )
    .unwrap();
    let x942_b = x942kdf::derive(
        hf,
        &key16,
        x942kdf::CekAlg::Aes128Wrap,
        b"u2",
        b"",
        b"",
        b"",
        true,
        16,
    )
    .unwrap();
    assert_eq!(x942_a.len(), 16);
    assert_ne!(x942_a, vec![0u8; 16]);
    assert_ne!(x942_a, x942_b);

    let pk12_a = pkcs12kdf::derive(hf, b"pw", b"salt", 1, 10, 16).unwrap();
    let pk12_b = pkcs12kdf::derive(hf, b"pw", b"salt", 2, 10, 16).unwrap();
    assert_eq!(pk12_a.len(), 16);
    assert_ne!(pk12_a, vec![0u8; 16]);
    assert_ne!(pk12_a, pk12_b);

    // PBES2 round-trip + error paths
    let kdf = Pbes2Kdf::Pbkdf2 {
        hash: HashId::Sha256,
        iterations: 10,
    };
    let ct = pbes2_encrypt(b"pw", b"saltsalt", &kdf, Pbes2Cipher::Aes128Cbc, b"msg").unwrap();
    assert_ne!(ct.as_slice(), b"msg");
    assert_eq!(
        pbes2_decrypt(b"pw", b"saltsalt", &kdf, Pbes2Cipher::Aes128Cbc, &ct).unwrap(),
        b"msg"
    );
    assert_eq!(
        pbes2_decrypt(b"pw", b"saltsalt", &kdf, Pbes2Cipher::Aes128Cbc, &ct[..16]),
        Err(CryptoError::InvalidLength)
    );
    assert_ne!(
        pbes2_decrypt(b"wrong-pw", b"saltsalt", &kdf, Pbes2Cipher::Aes128Cbc, &ct),
        Ok(b"msg".to_vec())
    );

    // Finite-field DH actual key agreement
    let params = DhParams::modp2048();
    let mut rng = OsRng;
    let alice = DhPrivateKey::generate(params.clone(), &mut rng).unwrap();
    let bob = DhPrivateKey::generate(params, &mut rng).unwrap();
    let s_a = alice.diffie_hellman(&bob.public_key()).unwrap();
    let s_b = bob.diffie_hellman(&alice.public_key()).unwrap();
    assert_eq!(s_a, s_b);
    assert_eq!(s_a.len(), 256);
}

#[cfg(all(feature = "legacy", feature = "std", feature = "asymmetric"))]
#[test]
fn legacy_tier_surface_and_extensions() {
    use crown::envelope::EvpHash;
    use crown::hazmat::envelope::{EvpBlockCipher, EvpStreamCipher};
    use crown::hazmat::modes::{BlockDecryptor, BlockEncryptor};
    use crown::legacy::aead::cbc_hmac::CbcHmacSha256;
    use crown::legacy::block::{blowfish::Blowfish, des::Des, xtea::Xtea};
    use crown::legacy::dsa::{DsaParams, DsaPrivateKey};
    use crown::legacy::envelope::{
        EvpAeadLegacyExt, EvpBlockLegacyExt, EvpHashLegacyExt, EvpStreamLegacyExt,
    };
    use crown::legacy::hash::{md2, md4, md5, md5_sha1, mdc2, ripemd160, whirlpool};
    use crown::legacy::kdf::pbkdf1;
    use crown::legacy::modes::{cfb::Cfb, ecb::Ecb, ofb::Ofb};
    use crown::legacy::stream::{
        rabbit::Rabbit, rc4::Rc4, sober128::Sober128, sosemanuk::Sosemanuk,
    };
    use crown::rng::OsRng;

    // Legacy hashes: independent standard KAT digests for "abc"
    assert_eq!(
        hex::encode(md2::sum_md2(b"abc")),
        "da853b0d3f88d99b30283a69e6ded6bb"
    );
    assert_eq!(
        hex::encode(md4::sum_md4(b"abc")),
        "a448017aaf21d8525fc10ae87aa6729d"
    );
    assert_eq!(
        hex::encode(md5::sum_md5(b"abc")),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    assert_eq!(
        md5_sha1::sum_md5_sha1(b"abc").as_slice(),
        [
            md5::sum_md5(b"abc").as_slice(),
            crown::hazmat::hash::sha1::sum(b"abc").as_slice(),
        ]
        .concat()
        .as_slice()
    );
    assert_eq!(
        hex::encode(mdc2::sum_mdc2(b"abc")),
        "3ff42120ee863f5d910cf2ee5064f82f"
    );
    assert_eq!(
        hex::encode(ripemd160::sum_ripemd160(b"abc")),
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    );
    assert_eq!(
        hex::encode(whirlpool::sum_whirlpool(b"abc")),
        "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c\
         7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5"
    );

    let mut emd5 = EvpHash::new_md5().unwrap();
    emd5.update(b"abc");
    assert_eq!(emd5.sum(), md5::sum_md5(b"abc"));

    // Legacy block ciphers & modes
    let key8 = [0x11u8; 8];
    let key16 = [0x22u8; 16];
    let iv8 = [0x33u8; 8];
    assert_block_roundtrip(&Des::new(&key8).unwrap(), 8);
    assert_block_roundtrip(&Blowfish::new(&key16).unwrap(), 8);
    assert_block_roundtrip(&Xtea::new(&key16).unwrap(), 8);

    let mut ecb = Des::new(&key8).unwrap().to_ecb().unwrap();
    let mut blk8 = [0x44u8; 8];
    ecb.encrypt(&mut blk8).unwrap();
    assert_ne!(blk8, [0x44u8; 8]);
    ecb.decrypt(&mut blk8).unwrap();
    assert_eq!(blk8, [0x44u8; 8]);

    let mut cfb_enc = Des::new(&key8).unwrap().to_cfb_encryptor(&iv8).unwrap();
    let mut cfb_dec = Des::new(&key8).unwrap().to_cfb_decryptor(&iv8).unwrap();
    let mut cfb_buf = *b"cfb-test";
    cfb_enc.apply_keystream(&mut cfb_buf).unwrap();
    assert_ne!(&cfb_buf, b"cfb-test");
    cfb_dec.apply_keystream(&mut cfb_buf).unwrap();
    assert_eq!(&cfb_buf, b"cfb-test");

    assert_stream_roundtrip(
        Des::new(&key8).unwrap().to_ofb(&iv8).unwrap(),
        Des::new(&key8).unwrap().to_ofb(&iv8).unwrap(),
    );

    // Legacy stream ciphers
    assert_stream_roundtrip(Rc4::new(&key8).unwrap(), Rc4::new(&key8).unwrap());
    assert_stream_roundtrip(
        Rabbit::new(&key16, Some(&iv8)).unwrap(),
        Rabbit::new(&key16, Some(&iv8)).unwrap(),
    );
    let mut sober_e = Sober128::new(&key16).unwrap();
    sober_e.set_iv(&iv8).unwrap();
    let mut sober_d = Sober128::new(&key16).unwrap();
    sober_d.set_iv(&iv8).unwrap();
    assert_stream_roundtrip(sober_e, sober_d);

    let mut sose_e = Sosemanuk::new(&key16).unwrap();
    sose_e.set_iv(&key16).unwrap();
    let mut sose_d = Sosemanuk::new(&key16).unwrap();
    sose_d.set_iv(&key16).unwrap();
    assert_stream_roundtrip(sose_e, sose_d);

    // Legacy CBC-HMAC (round-trip + tampered ciphertext rejection)
    let cbc_hmac = CbcHmacSha256::new(&[0x55u8; 16], [0x77u8; 16], &[0x66u8; 32]).unwrap();
    let explicit_iv = [0x88u8; 16];
    let mut header = [0u8; 13];
    header[8] = 0x17;
    header[9..11].copy_from_slice(&0x0303u16.to_be_bytes());
    let sealed = cbc_hmac
        .seal(&header, b"legacy", Some(&explicit_iv))
        .unwrap();
    header[11..13].copy_from_slice(&(sealed.len() as u16).to_be_bytes());
    assert_eq!(cbc_hmac.open(&header, &sealed).unwrap(), b"legacy");
    let mut bad_sealed = sealed.clone();
    bad_sealed[0] ^= 0x01;
    assert_eq!(
        cbc_hmac.open(&header, &bad_sealed),
        Err(CryptoError::AuthenticationFailed)
    );

    // Legacy PBKDF1 (OpenSSL KAT for MD5("password", "saltsalt", 1))
    assert_eq!(
        hex::encode(pbkdf1::derive(EvpHash::new_md5, b"password", b"saltsalt", 1, 16).unwrap()),
        "fdbdf3419fff98bdb0241390f62a9db3"
    );

    // Legacy DSA sign / verify / tamper rejection
    let mut rng = OsRng;
    let dsa_key = DsaPrivateKey::generate(DsaParams::dsa_2048_256(), &mut rng).unwrap();
    let dsa_pub = dsa_key.public_key();
    let sig = dsa_key
        .sign(crown::ecdsa::DigestId::Sha256, b"legacy-dsa-msg", &mut rng)
        .unwrap();
    dsa_pub
        .verify(crown::ecdsa::DigestId::Sha256, b"legacy-dsa-msg", &sig)
        .unwrap();
    assert_eq!(
        dsa_pub.verify(crown::ecdsa::DigestId::Sha256, b"tampered", &sig),
        Err(CryptoError::AuthenticationFailed)
    );

    // Legacy EVP extension traits
    let mut evp_des = EvpBlockCipher::new_des_cbc(&key8, &iv8).unwrap();
    let mut buf = b"legacy-cbc".to_vec();
    evp_des.encrypt_alloc(&mut buf).unwrap();
    assert_ne!(buf.as_slice(), b"legacy-cbc");
    evp_des.decrypt_alloc(&mut buf).unwrap();
    assert_eq!(buf, b"legacy-cbc");

    let mut evp_rc4_e = EvpStreamCipher::new_rc4(&key8).unwrap();
    let mut evp_rc4_d = EvpStreamCipher::new_rc4(&key8).unwrap();
    let mut rc4_buf = b"legacy-rc4".to_vec();
    evp_rc4_e.encrypt(&mut rc4_buf).unwrap();
    assert_ne!(rc4_buf.as_slice(), b"legacy-rc4");
    evp_rc4_d.decrypt(&mut rc4_buf).unwrap();
    assert_eq!(rc4_buf, b"legacy-rc4");

    let evp_kseed_gcm = EvpAeadCipher::new_kseed_gcm(&key16).unwrap();
    assert_evp_aead_roundtrip_and_tamper(
        &evp_kseed_gcm,
        &[0x99u8; 12],
        b"aad",
        b"legacy-kseed-gcm",
    );
}
