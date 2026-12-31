//! RFC 9180 HPKE Known-Answer Tests, validation checks, and edge-case tests.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{CryptoError, CryptoResult};
use crate::hpke::*;
use crate::internal::ec::{self, CurveId};
use crate::rng::CryptoRng;

struct TestRng(u64);

impl TestRng {
    const fn new(seed: u64) -> Self {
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

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert!(bytes.len().is_multiple_of(2), "odd hex length");
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte"),
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0]) << 4) | nibble(pair[1]));
    }
    out
}

struct Rfc9180Vector<'a> {
    suite: HpkeSuite,
    info: &'a str,
    ikm_e: &'a str,
    ikm_r: &'a str,
    sk_em: &'a str,
    pk_em: &'a str,
    sk_rm: &'a str,
    pk_rm: &'a str,
    enc: &'a str,
    shared_secret: &'a str,
    key: &'a str,
    base_nonce: &'a str,
    exporter_secret: &'a str,
    aad0: &'a str,
    pt0: &'a str,
    ct0: &'a str,
    aad1: &'a str,
    pt1: &'a str,
    ct1: &'a str,
    exports: [(&'a str, usize, &'a str); 3],
}

fn verify_rfc9180_vector(v: &Rfc9180Vector<'_>) {
    let info = decode_hex(v.info);
    let ikm_e = decode_hex(v.ikm_e);
    let ikm_r = decode_hex(v.ikm_r);

    // 1. DeriveKeyPair checks for both ephemeral and recipient key pairs.
    let (sk_e, pk_e) = derive_key_pair(v.suite.kem, &ikm_e).unwrap();
    assert_eq!(sk_e.as_bytes(), decode_hex(v.sk_em));
    assert_eq!(pk_e.as_bytes(), decode_hex(v.pk_em));

    let (sk_r, pk_r) = derive_key_pair(v.suite.kem, &ikm_r).unwrap();
    assert_eq!(sk_r.as_bytes(), decode_hex(v.sk_rm));
    assert_eq!(pk_r.as_bytes(), decode_hex(v.pk_rm));

    // 2. Deterministic Encap and Decap checks.
    let (shared_s, enc) = encap_deterministic(v.suite.kem, pk_r.as_bytes(), &ikm_e).unwrap();
    assert_eq!(enc, decode_hex(v.enc));
    assert_eq!(shared_s.as_bytes(), decode_hex(v.shared_secret));

    let shared_r = decap(v.suite.kem, &enc, sk_r.as_bytes()).unwrap();
    assert_eq!(shared_r.as_bytes(), decode_hex(v.shared_secret));

    // 3. Key schedule intermediate values (key, base_nonce, exporter_secret).
    let (enc2, mut sender) =
        setup_base_sender_deterministic(v.suite, pk_r.as_bytes(), &info, &ikm_e).unwrap();
    assert_eq!(enc2, enc);
    assert_eq!(sender.inner.key, decode_hex(v.key));
    assert_eq!(sender.inner.base_nonce.as_slice(), decode_hex(v.base_nonce));
    assert_eq!(sender.inner.exporter_secret, decode_hex(v.exporter_secret));

    let mut receiver = setup_base_receiver(v.suite, &enc, sk_r.as_bytes(), &info).unwrap();
    assert_eq!(receiver.inner.key, decode_hex(v.key));
    assert_eq!(
        receiver.inner.base_nonce.as_slice(),
        decode_hex(v.base_nonce)
    );
    assert_eq!(
        receiver.inner.exporter_secret,
        decode_hex(v.exporter_secret)
    );

    // 4. Encrypt & decrypt seq 0 and seq 1.
    let aad0 = decode_hex(v.aad0);
    let pt0 = decode_hex(v.pt0);
    let expected_ct0 = decode_hex(v.ct0);
    let ct0 = sender.seal(&aad0, &pt0).unwrap();
    assert_eq!(ct0, expected_ct0);
    assert_eq!(sender.seq(), 1);
    assert_eq!(receiver.open(&aad0, &ct0).unwrap(), pt0);
    assert_eq!(receiver.seq(), 1);

    let aad1 = decode_hex(v.aad1);
    let pt1 = decode_hex(v.pt1);
    let expected_ct1 = decode_hex(v.ct1);
    let ct1 = sender.seal(&aad1, &pt1).unwrap();
    assert_eq!(ct1, expected_ct1);
    assert_eq!(sender.seq(), 2);
    assert_eq!(receiver.open(&aad1, &ct1).unwrap(), pt1);
    assert_eq!(receiver.seq(), 2);

    // 5. Single-shot open matches seq 0 ciphertext.
    assert_eq!(
        open(v.suite, &enc, sk_r.as_bytes(), &info, &aad0, &expected_ct0).unwrap(),
        pt0
    );

    // 6. Secret exports.
    for (ctx_hex, len, expected_hex) in v.exports {
        let ctx_bytes = decode_hex(ctx_hex);
        let expected = decode_hex(expected_hex);
        assert_eq!(
            sender.export(&ctx_bytes, len).unwrap().as_slice(),
            expected.as_slice()
        );
        assert_eq!(
            receiver.export(&ctx_bytes, len).unwrap().as_slice(),
            expected.as_slice()
        );
    }
}

#[test]
fn rfc9180_appendix_a1_x25519_sha256_aes128gcm() {
    verify_rfc9180_vector(&Rfc9180Vector {
        suite: HpkeSuite::new(
            KemId::DhkemX25519HkdfSha256,
            KdfId::HkdfSha256,
            AeadId::Aes128Gcm,
        ),
        info: "4f6465206f6e2061204772656369616e2055726e",
        ikm_e: "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
        ikm_r: "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
        sk_em: "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        pk_em: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        sk_rm: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        pk_rm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        shared_secret: "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
        key: "4531685d41d65f03dc48f6b8302c05b0",
        base_nonce: "56d890e5accaaf011cff4b7d",
        exporter_secret: "45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8",
        aad0: "436f756e742d30",
        pt0: "4265617574792069732074727574682c20747275746820626561757479",
        ct0: "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
        aad1: "436f756e742d31",
        pt1: "4265617574792069732074727574682c20747275746820626561757479",
        ct1: "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
        exports: [
            (
                "",
                32,
                "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee",
            ),
            (
                "00",
                32,
                "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5",
            ),
            (
                "54657374436f6e74657874",
                32,
                "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931",
            ),
        ],
    });
}

#[test]
fn rfc9180_appendix_a2_x25519_sha256_chacha20poly1305() {
    verify_rfc9180_vector(&Rfc9180Vector {
        suite: HpkeSuite::new(
            KemId::DhkemX25519HkdfSha256,
            KdfId::HkdfSha256,
            AeadId::ChaCha20Poly1305,
        ),
        info: "4f6465206f6e2061204772656369616e2055726e",
        ikm_e: "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
        ikm_r: "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
        sk_em: "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
        pk_em: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        sk_rm: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
        pk_rm: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
        enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        shared_secret: "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7",
        key: "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91",
        base_nonce: "5c4d98150661b848853b547f",
        exporter_secret: "a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922",
        aad0: "436f756e742d30",
        pt0: "4265617574792069732074727574682c20747275746820626561757479",
        ct0: "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        aad1: "436f756e742d31",
        pt1: "4265617574792069732074727574682c20747275746820626561757479",
        ct1: "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
        exports: [
            (
                "",
                32,
                "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e",
            ),
            (
                "00",
                32,
                "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69",
            ),
            (
                "54657374436f6e74657874",
                32,
                "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53",
            ),
        ],
    });
}

#[test]
fn rfc9180_appendix_a3_p256_sha256_aes128gcm() {
    verify_rfc9180_vector(&Rfc9180Vector {
        suite: HpkeSuite::new(
            KemId::DhkemP256HkdfSha256,
            KdfId::HkdfSha256,
            AeadId::Aes128Gcm,
        ),
        info: "4f6465206f6e2061204772656369616e2055726e",
        ikm_e: "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e",
        ikm_r: "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
        sk_em: "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
        pk_em: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        sk_rm: "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
        pk_rm: "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
        enc: "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        shared_secret: "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
        key: "868c066ef58aae6dc589b6cfdd18f97e",
        base_nonce: "4e0bc5018beba4bf004cca59",
        exporter_secret: "14ad94af484a7ad3ef40e9f3be99ecc6fa9036df9d4920548424df127ee0d99f",
        aad0: "436f756e742d30",
        pt0: "4265617574792069732074727574682c20747275746820626561757479",
        ct0: "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
        aad1: "436f756e742d31",
        pt1: "4265617574792069732074727574682c20747275746820626561757479",
        ct1: "fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06646e0329cbdf3c3cd655b28e82",
        exports: [
            (
                "",
                32,
                "5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d",
            ),
            (
                "00",
                32,
                "6cff87658931bda83dc857e6353efe4987a201b849658d9b047aab4cf216e796",
            ),
            (
                "54657374436f6e74657874",
                32,
                "d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a",
            ),
        ],
    });
}

#[test]
fn rfc9180_appendix_a6_p521_sha512_aes256gcm() {
    verify_rfc9180_vector(&Rfc9180Vector {
        suite: HpkeSuite::new(
            KemId::DhkemP521HkdfSha512,
            KdfId::HkdfSha512,
            AeadId::Aes256Gcm,
        ),
        info: "4f6465206f6e2061204772656369616e2055726e",
        ikm_e: "7f06ab8215105fc46aceeb2e3dc5028b44364f960426eb0d8e4026c2f8b5d7e7a986688f1591abf5ab753c357a5d6f0440414b4ed4ede71317772ac98d9239f70904",
        ikm_r: "2ad954bbe39b7122529f7dde780bff626cd97f850d0784a432784e69d86eccaade43b6c10a8ffdb94bf943c6da479db137914ec835a7e715e36e45e29b587bab3bf1",
        sk_em: "014784c692da35df6ecde98ee43ac425dbdd0969c0c72b42f2e708ab9d535415a8569bdacfcc0a114c85b8e3f26acf4d68115f8c91a66178cdbd03b7bcc5291e374b",
        pk_em: "040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a49055758425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de12051f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5739d2f29b0",
        sk_rm: "01462680369ae375e4b3791070a7458ed527842f6a98a79ff5e0d4cbde83c27196a3916956655523a6a2556a7af62c5cadabe2ef9da3760bb21e005202f7b2462847",
        pk_rm: "0401b45498c1714e2dce167d3caf162e45e0642afc7ed435df7902ccae0e84ba0f7d373f646b7738bbbdca11ed91bdeae3cdcba3301f2457be452f271fa6837580e661012af49583a62e48d44bed350c7118c0d8dc861c238c72a2bda17f64704f464b57338e7f40b60959480c0e58e6559b190d81663ed816e523b6b6a418f66d2451ec64",
        enc: "040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a49055758425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de12051f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5739d2f29b0",
        shared_secret: "776ab421302f6eff7d7cb5cb1adaea0cd50872c71c2d63c30c4f1d5e43653336fef33b103c67e7a98add2d3b66e2fda95b5b2a667aa9dac7e59cc1d46d30e818",
        key: "751e346ce8f0ddb2305c8a2a85c70d5cf559c53093656be636b9406d4d7d1b70",
        base_nonce: "55ff7a7d739c69f44b25447b",
        exporter_secret: "e4ff9dfbc732a2b9c75823763c5ccc954a2c0648fc6de80a58581252d0ee3215388a4455e69086b50b87eb28c169a52f42e71de4ca61c920e7bd24c95cc3f992",
        aad0: "436f756e742d30",
        pt0: "4265617574792069732074727574682c20747275746820626561757479",
        ct0: "170f8beddfe949b75ef9c387e201baf4132fa7374593dfafa90768788b7b2b200aafcc6d80ea4c795a7c5b841a",
        aad1: "436f756e742d31",
        pt1: "4265617574792069732074727574682c20747275746820626561757479",
        ct1: "d9ee248e220ca24ac00bbbe7e221a832e4f7fa64c4fbab3945b6f3af0c5ecd5e16815b328be4954a05fd352256",
        exports: [
            (
                "",
                32,
                "05e2e5bd9f0c30832b80a279ff211cc65eceb0d97001524085d609ead60d0412",
            ),
            (
                "00",
                32,
                "fca69744bb537f5b7a1596dbf34eaa8d84bf2e3ee7f1a155d41bd3624aa92b63",
            ),
            (
                "54657374436f6e74657874",
                32,
                "f389beaac6fcf6c0d9376e20f97e364f0609a88f1bc76d7328e9104df8477013",
            ),
        ],
    });
}

/// Cross-verified against OpenSSL 4.1.1 (`OSSL_HPKE_*`) for
/// `DHKEM(P-384, HKDF-SHA384)`, `HKDF-SHA384`, `AES-256-GCM`.
#[test]
fn openssl_cross_verified_p384_sha384_aes256gcm() {
    let suite = HpkeSuite::new(
        KemId::DhkemP384HkdfSha384,
        KdfId::HkdfSha384,
        AeadId::Aes256Gcm,
    );
    let ikm_e = decode_hex(
        "3132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60",
    );
    let ikm_r = decode_hex(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30",
    );
    let expected_sk_rm = decode_hex(
        "8d48027eb77b9bd59b29365381d4f92c8dc9e7f17dd9aa59c1b74c2222b1fa2d972cf3467cf9a3ee29467bc92ec0fdb2",
    );
    let expected_pk_rm = decode_hex(
        "042ec7e1544a4bab67d3d9b331d7f6301aacc0dd8baec9e0d83f829a13dec5e9488f41e1c5ae5eb9445d35c542e388a206ea48a435303f522ad6f84e14f93cf5b4c23a5929807f02f88f9782e065788bcf5cd13f81d7c5b1c7425746d3a0240245",
    );
    let expected_enc = decode_hex(
        "043dbf91919944382c4363a0fd8020f2f4638238b76e9e7a173dad9744fea54dd73902e4f3cb6c4a79fece0f1aded80c3cff1e33eecf98b0578137fee13e79e6fcd445c78b3ea4c5c5f66a72664d1fff8255ed701c4921b2310341f17c300ac370",
    );
    let expected_ct0 = decode_hex(
        "77d736624cbb001092cfb240fcbffe9b60c96f6ade97f74c5b20900cd1652196d7cf69e6cb0426d395d7d1f0a7",
    );
    let expected_ct1 = decode_hex(
        "3267de4ff2aaafd85a76166bf89bb75209acfcba2b9b0a443afdbba64f28a0d7423eae0f7a7e3169370fd5cfc7",
    );
    let expected_exp0 =
        decode_hex("c12b42a27dbb18fffcfdb3643ccf3b0def059d9008b61dcfc2cf2580de405979");
    let expected_exp1 =
        decode_hex("a16371c6edee65366d5cb04486a5c79f211019f478877cb1cb53156e5483a061");
    let expected_exp2 =
        decode_hex("f2bab9a6e41917ad2e754f75a4b0eb9e6972d6c560c91694c416f5f994927391");

    let info = b"Ode on a Grecian Urn";
    let pt = b"Beauty is truth, truth beauty";

    let (sk_r, pk_r) = derive_key_pair(suite.kem, &ikm_r).unwrap();
    assert_eq!(sk_r.as_bytes(), expected_sk_rm);
    assert_eq!(pk_r.as_bytes(), expected_pk_rm);

    let (enc, mut sender) =
        setup_base_sender_deterministic(suite, pk_r.as_bytes(), info, &ikm_e).unwrap();
    assert_eq!(enc, expected_enc);

    let mut receiver = setup_base_receiver(suite, &enc, sk_r.as_bytes(), info).unwrap();

    let ct0 = sender.seal(b"Count-0", pt).unwrap();
    assert_eq!(ct0, expected_ct0);
    assert_eq!(receiver.open(b"Count-0", &ct0).unwrap(), pt);

    let ct1 = sender.seal(b"Count-1", pt).unwrap();
    assert_eq!(ct1, expected_ct1);
    assert_eq!(receiver.open(b"Count-1", &ct1).unwrap(), pt);

    assert_eq!(
        sender.export(b"", 32).unwrap().as_slice(),
        expected_exp0.as_slice()
    );
    assert_eq!(
        receiver.export(b"", 32).unwrap().as_slice(),
        expected_exp0.as_slice()
    );
    assert_eq!(
        sender.export(&[0x00], 32).unwrap().as_slice(),
        expected_exp1.as_slice()
    );
    assert_eq!(
        receiver.export(&[0x00], 32).unwrap().as_slice(),
        expected_exp1.as_slice()
    );
    assert_eq!(
        sender.export(b"TestContext", 32).unwrap().as_slice(),
        expected_exp2.as_slice()
    );
    assert_eq!(
        receiver.export(b"TestContext", 32).unwrap().as_slice(),
        expected_exp2.as_slice()
    );
}

#[test]
fn roundtrip_all_kems_kdfs_and_aeads() {
    let mut rng = TestRng::new(0x4850_4b45);
    let kems = [
        KemId::DhkemP256HkdfSha256,
        KemId::DhkemP384HkdfSha384,
        KemId::DhkemP521HkdfSha512,
        KemId::DhkemX25519HkdfSha256,
    ];
    let kdfs = [KdfId::HkdfSha256, KdfId::HkdfSha384, KdfId::HkdfSha512];
    let aeads = [
        AeadId::Aes128Gcm,
        AeadId::Aes256Gcm,
        AeadId::ChaCha20Poly1305,
    ];

    for kem in kems {
        let (sk_r, pk_r) = generate_key_pair(kem, &mut rng).unwrap();
        let (sk_wrong, _) = generate_key_pair(kem, &mut rng).unwrap();
        assert_eq!(sk_r.as_bytes().len(), kem.n_sk());
        assert_eq!(pk_r.as_bytes().len(), kem.n_pk());

        for kdf in kdfs {
            for aead in aeads {
                let suite = HpkeSuite::new(kem, kdf, aead);
                let (enc, ct) = seal(
                    suite,
                    pk_r.as_bytes(),
                    b"suite-info",
                    b"suite-aad",
                    b"hello hpke",
                    &mut rng,
                )
                .unwrap();
                assert_eq!(enc.len(), kem.n_enc());
                let pt = open(
                    suite,
                    &enc,
                    sk_r.as_bytes(),
                    b"suite-info",
                    b"suite-aad",
                    &ct,
                )
                .unwrap();
                assert_eq!(pt, b"hello hpke");

                // Empty plaintext, AAD, and info round-trip cleanly.
                let (enc_empty, ct_empty) =
                    seal(suite, pk_r.as_bytes(), b"", b"", b"", &mut rng).unwrap();
                assert_eq!(ct_empty.len(), aead.n_t());
                assert!(
                    open(suite, &enc_empty, sk_r.as_bytes(), b"", b"", &ct_empty)
                        .unwrap()
                        .is_empty()
                );

                // Tampered ciphertext body, tampered tag, wrong AAD, wrong info, wrong sk,
                // tampered empty-plaintext tag, and short ciphertexts (< TAG_LEN) all fail.
                let mut tampered = ct.clone();
                tampered[0] ^= 0x80;
                assert_eq!(
                    open(
                        suite,
                        &enc,
                        sk_r.as_bytes(),
                        b"suite-info",
                        b"suite-aad",
                        &tampered,
                    )
                    .unwrap_err(),
                    CryptoError::AuthenticationFailed
                );
                let mut tampered_tag = ct.clone();
                *tampered_tag.last_mut().unwrap() ^= 0x01;
                assert_eq!(
                    open(
                        suite,
                        &enc,
                        sk_r.as_bytes(),
                        b"suite-info",
                        b"suite-aad",
                        &tampered_tag,
                    )
                    .unwrap_err(),
                    CryptoError::AuthenticationFailed
                );
                assert_eq!(
                    open(
                        suite,
                        &enc,
                        sk_r.as_bytes(),
                        b"suite-info",
                        b"wrong-aad",
                        &ct,
                    )
                    .unwrap_err(),
                    CryptoError::AuthenticationFailed
                );
                assert_eq!(
                    open(
                        suite,
                        &enc,
                        sk_r.as_bytes(),
                        b"wrong-info",
                        b"suite-aad",
                        &ct,
                    )
                    .unwrap_err(),
                    CryptoError::AuthenticationFailed
                );
                assert_eq!(
                    open(
                        suite,
                        &enc,
                        sk_wrong.as_bytes(),
                        b"suite-info",
                        b"suite-aad",
                        &ct,
                    )
                    .unwrap_err(),
                    CryptoError::AuthenticationFailed
                );
                let mut tampered_empty = ct_empty.clone();
                tampered_empty[0] ^= 0x01;
                assert_eq!(
                    open(
                        suite,
                        &enc_empty,
                        sk_r.as_bytes(),
                        b"",
                        b"",
                        &tampered_empty
                    )
                    .unwrap_err(),
                    CryptoError::AuthenticationFailed
                );
                for short in [&[][..], &[0u8; 15]] {
                    assert_eq!(
                        open(
                            suite,
                            &enc,
                            sk_r.as_bytes(),
                            b"suite-info",
                            b"suite-aad",
                            short,
                        )
                        .unwrap_err(),
                        CryptoError::AuthenticationFailed
                    );
                }
            }
        }
    }
}

#[test]
fn sequence_overflow_and_failed_open_preserve_seq() {
    let mut rng = TestRng::new(0x5345_5131);
    let suite = HpkeSuite::new(
        KemId::DhkemX25519HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::ChaCha20Poly1305,
    );
    let (sk_r, pk_r) = generate_key_pair(suite.kem, &mut rng).unwrap();
    let (enc, mut sender) = setup_base_sender(suite, pk_r.as_bytes(), b"info", &mut rng).unwrap();
    let mut receiver = setup_base_receiver(suite, &enc, sk_r.as_bytes(), b"info").unwrap();

    // Failed open must NOT advance receiver sequence number.
    let ct0 = sender.seal(b"aad0", b"msg0").unwrap();
    let ct1 = sender.seal(b"aad1", b"msg1").unwrap();
    assert_eq!(
        receiver.open(b"wrong-aad", &ct0).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(receiver.seq(), 0);
    assert_eq!(receiver.open(b"aad0", &ct0).unwrap(), b"msg0");
    assert_eq!(receiver.seq(), 1);
    assert_eq!(receiver.open(b"aad1", &ct1).unwrap(), b"msg1");
    assert_eq!(receiver.seq(), 2);

    // At u64::MAX - 1, one message succeeds and advances seq to u64::MAX;
    // the next call MUST fail with CounterOverflow.
    sender.inner.seq = u64::MAX - 1;
    receiver.inner.seq = u64::MAX - 1;
    let last_ct = sender.seal(b"last", b"final").unwrap();
    assert_eq!(sender.seq(), u64::MAX);
    assert_eq!(receiver.open(b"last", &last_ct).unwrap(), b"final");
    assert_eq!(receiver.seq(), u64::MAX);

    assert_eq!(
        sender.seal(b"overflow", b"nope").unwrap_err(),
        CryptoError::CounterOverflow
    );
    assert_eq!(
        receiver.open(b"overflow", &last_ct).unwrap_err(),
        CryptoError::CounterOverflow
    );
}

#[test]
fn peer_and_private_key_validation() {
    let mut rng = TestRng::new(0x5641_4c31);

    // X25519 rejects wrong lengths and low-order points (all-zero, order-8).
    let order8: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    let (x_sk, x_pk) = generate_key_pair(KemId::DhkemX25519HkdfSha256, &mut rng).unwrap();
    let (_, x_enc) = encap(KemId::DhkemX25519HkdfSha256, x_pk.as_bytes(), &mut rng).unwrap();
    for bad_len in [&[][..], &[0u8; 31], &[0u8; 33]] {
        assert_eq!(
            encap(KemId::DhkemX25519HkdfSha256, bad_len, &mut rng).unwrap_err(),
            CryptoError::InvalidKey("hpke: invalid X25519 public key length")
        );
        assert_eq!(
            decap(KemId::DhkemX25519HkdfSha256, bad_len, x_sk.as_bytes()).unwrap_err(),
            CryptoError::InvalidKey("hpke: invalid X25519 public key length")
        );
    }
    for low_order in [&[0u8; 32][..], &order8[..]] {
        assert_eq!(
            encap(KemId::DhkemX25519HkdfSha256, low_order, &mut rng).unwrap_err(),
            CryptoError::InvalidKey("hpke: low-order X25519 public key")
        );
        assert_eq!(
            decap(KemId::DhkemX25519HkdfSha256, low_order, x_sk.as_bytes()).unwrap_err(),
            CryptoError::InvalidKey("hpke: low-order X25519 public key")
        );
    }
    assert_eq!(
        decap(KemId::DhkemX25519HkdfSha256, &x_enc, &[1u8; 8]).unwrap_err(),
        CryptoError::InvalidKeySize {
            expected: "32",
            actual: 8,
        }
    );

    // NIST curves reject empty, infinity, compressed, off-curve, non-canonical x/y >= p, and bad sk.
    for (kem, curve_id) in [
        (KemId::DhkemP256HkdfSha256, CurveId::P256),
        (KemId::DhkemP384HkdfSha384, CurveId::P384),
        (KemId::DhkemP521HkdfSha512, CurveId::P521),
    ] {
        let curve = ec::curve(curve_id);
        let coord_len = ec::field_bytes(&curve);
        let (sk, pk) = generate_key_pair(kem, &mut rng).unwrap();

        // Empty and infinity
        for bad_enc in [&[][..], &[0x00][..]] {
            assert_eq!(
                encap(kem, bad_enc, &mut rng).unwrap_err(),
                CryptoError::InvalidKey("hpke: invalid uncompressed EC public key encoding")
            );
        }

        // Compressed encoding
        let mut compressed = vec![if pk.as_bytes().last().unwrap() & 1 == 1 {
            0x03
        } else {
            0x02
        }];
        compressed.extend_from_slice(&pk.as_bytes()[1..1 + coord_len]);
        assert_eq!(
            encap(kem, &compressed, &mut rng).unwrap_err(),
            CryptoError::InvalidKey("hpke: invalid uncompressed EC public key encoding")
        );

        // Off-curve point
        let mut off_curve = pk.as_bytes().to_vec();
        *off_curve.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            encap(kem, &off_curve, &mut rng).unwrap_err(),
            CryptoError::InvalidKey("hpke: EC public key is not on curve")
        );
        assert_eq!(
            decap(kem, &off_curve, sk.as_bytes()).unwrap_err(),
            CryptoError::InvalidKey("hpke: EC public key is not on curve")
        );

        // Non-canonical x == p and y == p
        let p_bytes = curve.p.to_be_bytes_padded(coord_len).unwrap();
        let mut non_canonical_x = vec![0x04];
        non_canonical_x.extend_from_slice(&p_bytes);
        non_canonical_x.extend_from_slice(&pk.as_bytes()[1 + coord_len..]);
        assert_eq!(
            encap(kem, &non_canonical_x, &mut rng).unwrap_err(),
            CryptoError::InvalidKey("hpke: EC public key coordinate out of field range")
        );

        let mut non_canonical_y = vec![0x04];
        non_canonical_y.extend_from_slice(&pk.as_bytes()[1..1 + coord_len]);
        non_canonical_y.extend_from_slice(&p_bytes);
        assert_eq!(
            encap(kem, &non_canonical_y, &mut rng).unwrap_err(),
            CryptoError::InvalidKey("hpke: EC public key coordinate out of field range")
        );

        // Invalid private keys: zero, order n, wrong length
        let (_, enc) = encap(kem, pk.as_bytes(), &mut rng).unwrap();
        assert_eq!(
            decap(kem, &enc, &vec![0u8; kem.n_sk()]).unwrap_err(),
            CryptoError::InvalidKey("hpke: EC private key out of range")
        );
        assert_eq!(
            decap(kem, &enc, &curve.n.to_be_bytes_padded(kem.n_sk()).unwrap()).unwrap_err(),
            CryptoError::InvalidKey("hpke: EC private key out of range")
        );
        assert_eq!(
            decap(kem, &enc, &[1u8; 8]).unwrap_err(),
            CryptoError::InvalidKeySize {
                expected: "curve scalar size",
                actual: 8,
            }
        );
    }
}

#[test]
fn export_length_bounds_and_redacted_debug() {
    let mut rng = TestRng::new(0x4445_4255);
    let suite = HpkeSuite::new(
        KemId::DhkemP256HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::Aes128Gcm,
    );
    let (sk, pk) = generate_key_pair(suite.kem, &mut rng).unwrap();
    let (shared, _) = encap(suite.kem, pk.as_bytes(), &mut rng).unwrap();

    // Export boundary checks across all three KDFs: 0 succeeds, 255*Nh matches
    // sender/receiver and depends on context, 255*Nh+1 fails.
    for kdf in [KdfId::HkdfSha256, KdfId::HkdfSha384, KdfId::HkdfSha512] {
        let s = HpkeSuite::new(KemId::DhkemP256HkdfSha256, kdf, AeadId::Aes128Gcm);
        let (enc_k, sender_k) = setup_base_sender(s, pk.as_bytes(), b"info", &mut rng).unwrap();
        let receiver_k = setup_base_receiver(s, &enc_k, sk.as_bytes(), b"info").unwrap();

        let max_len = 255 * kdf.n_h();
        assert!(sender_k.export(b"ctx", 0).unwrap().is_empty());
        let s_max = sender_k.export(b"ctx", max_len).unwrap();
        let r_max = receiver_k.export(b"ctx", max_len).unwrap();
        assert_eq!(s_max.len(), max_len);
        assert_eq!(s_max, r_max);
        assert_ne!(s_max, sender_k.export(b"other-ctx", max_len).unwrap());
        assert_eq!(
            sender_k.export(b"ctx", max_len + 1).unwrap_err(),
            CryptoError::InvalidLength
        );
    }

    let (enc2, sender) = setup_base_sender(suite, pk.as_bytes(), b"info", &mut rng).unwrap();
    let receiver = setup_base_receiver(suite, &enc2, sk.as_bytes(), b"info").unwrap();

    // Enforce exact redacted Debug representations so secret bytes cannot leak.
    assert_eq!(
        format!("{sk:?}"),
        format!("HpkePrivateKey {{ len: {}, .. }}", suite.kem.n_sk())
    );
    assert_eq!(
        format!("{shared:?}"),
        format!("SharedSecret {{ len: {}, .. }}", suite.kem.n_secret())
    );
    assert_eq!(
        format!("{sender:?}"),
        format!("SenderContext {{ suite: {suite:?}, seq: 0, .. }}")
    );
    assert_eq!(
        format!("{receiver:?}"),
        format!("ReceiverContext {{ suite: {suite:?}, seq: 0, .. }}")
    );
}

#[test]
fn algorithm_id_roundtrips() {
    // RFC 9180 Section 7.1 KEM wire IDs
    for (wire_id, kem) in [
        (0x0010, KemId::DhkemP256HkdfSha256),
        (0x0011, KemId::DhkemP384HkdfSha384),
        (0x0012, KemId::DhkemP521HkdfSha512),
        (0x0020, KemId::DhkemX25519HkdfSha256),
    ] {
        assert_eq!(kem.id(), wire_id);
        assert_eq!(KemId::from_u16(wire_id), Some(kem));
    }
    for unsupported in [0x0000, 0x0021, 0xffff] {
        assert_eq!(KemId::from_u16(unsupported), None);
    }

    // RFC 9180 Section 7.2 KDF wire IDs and Nh
    for (wire_id, kdf, nh) in [
        (0x0001, KdfId::HkdfSha256, 32),
        (0x0002, KdfId::HkdfSha384, 48),
        (0x0003, KdfId::HkdfSha512, 64),
    ] {
        assert_eq!(kdf.id(), wire_id);
        assert_eq!(KdfId::from_u16(wire_id), Some(kdf));
        assert_eq!(kdf.n_h(), nh);
    }
    for unsupported in [0x0000, 0x0004, 0xffff] {
        assert_eq!(KdfId::from_u16(unsupported), None);
    }

    // RFC 9180 Section 7.3 AEAD wire IDs and (Nk, Nn, Nt)
    for (wire_id, aead, nk) in [
        (0x0001, AeadId::Aes128Gcm, 16),
        (0x0002, AeadId::Aes256Gcm, 32),
        (0x0003, AeadId::ChaCha20Poly1305, 32),
    ] {
        assert_eq!(aead.id(), wire_id);
        assert_eq!(AeadId::from_u16(wire_id), Some(aead));
        assert_eq!(aead.n_k(), nk);
        assert_eq!(aead.n_n(), 12);
        assert_eq!(aead.n_t(), 16);
    }
    for unsupported in [0x0000, 0x0004, 0xffff] {
        assert_eq!(AeadId::from_u16(unsupported), None);
    }
}
