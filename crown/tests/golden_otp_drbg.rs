//! Golden-vector gate for OTP (HOTP/TOTP), DRBG, and PBES2.
//!
//! - HOTP/TOTP vectors are the official RFC 4226 App D / RFC 6238 App B values.
//! - DRBG vectors include official NIST SP 800-90A CAVP KATs (from NIST
//!   `drbgtestvectors.zip` via OpenSSL `evprand.txt`) for both `HmacDrbg`
//!   (SHA-256) and `HashDrbg` (SHA-256), covering personalization strings,
//!   additional input, and reseeding, alongside behavioral property checks.
//! - PBES2 tests verify roundtrip encryption/decryption and wrong-password rejection.

#[cfg(all(feature = "password", feature = "alloc"))]
use crown::hazmat::pbes2::{pbes2_decrypt, pbes2_encrypt, HashId, Pbes2Cipher, Pbes2Kdf};
use crown::otp::{hotp, totp};
#[cfg(feature = "alloc")]
use crown::rng::drbg::{HashDrbg, HmacDrbg};

// HOTP — RFC 4226 Appendix D (SHA-1, 6 digits, counters 0..9)

#[test]
fn test_golden_hotp() {
    // RFC 4226 Appendix D / RFC 6238 Appendix B SHA-1 secret.
    let secret: &[u8] = b"12345678901234567890";
    // Expected 6-digit HOTP values for counters 0..9.
    let expected: [u32; 10] = [
        755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
    ];

    let mut checked = 0usize;
    for (i, &exp) in expected.iter().enumerate() {
        let got = hotp(secret, i as u64, 6);
        assert_eq!(got, exp, "HOTP counter {}", i);
        checked += 1;
    }
    assert!(checked >= 10, "only {checked} HOTP vectors verified");
}

// TOTP — RFC 6238 Appendix B (SHA-1, 8 digits, step=30, t0=0)

#[test]
fn test_golden_totp() {
    let secret: &[u8] = b"12345678901234567890";
    // RFC 6238 Appendix B: (unix_time, expected 8-digit TOTP).
    let vectors: [(u64, u32); 6] = [
        (59, 94287082),
        (1111111109, 7081804),
        (1111111111, 14050471),
        (1234567890, 89005924),
        (2000000000, 69279037),
        (20000000000, 65353130),
    ];

    let mut checked = 0usize;
    for &(t, exp) in vectors.iter() {
        let got = totp(secret, t, 30, 8, 0);
        assert_eq!(got, exp, "TOTP time {}", t);
        checked += 1;
    }
    assert!(checked >= 6, "only {checked} TOTP vectors verified");
}

// DRBG — official NIST SP 800-90A CAVP KAT vectors (SHA-256) + determinism/reseed checks.

struct DrbgNoReseedKat {
    name: &'static str,
    entropy: &'static str,
    nonce: &'static str,
    personalization: &'static str,
    add_a: &'static str,
    add_b: &'static str,
    expected: &'static str,
}

struct DrbgReseedKat {
    name: &'static str,
    entropy: &'static str,
    nonce: &'static str,
    personalization: &'static str,
    reseed_a: &'static str,
    add_a: &'static str,
    reseed_b: &'static str,
    add_b: &'static str,
    expected: &'static str,
}

#[cfg(feature = "alloc")]
#[test]
fn test_nist_cavp_hmac_drbg_sha256() {
    // Official NIST SP 800-90A CAVP vectors (drbgtestvectors.zip / OpenSSL evprand.txt),
    // HMAC_DRBG(SHA-256), PredictionResistance = False, GenerateBits = 1024 (128 bytes).
    const NO_RESEED: &[DrbgNoReseedKat] = &[
        DrbgNoReseedKat {
            name: "hmac-drbg no-pers no-add",
            entropy: "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488",
            nonce: "659ba96c601dc69fc902940805ec0ca8",
            personalization: "",
            add_a: "",
            add_b: "",
            expected: "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8",
        },
        DrbgNoReseedKat {
            name: "hmac-drbg no-pers with-add",
            entropy: "d3cc4d1acf3dde0c4bd2290d262337042dc632948223d3a2eaab87da44295fbd",
            nonce: "0109b0e729f457328aa18569a9224921",
            personalization: "",
            add_a: "3c311848183c9a212a26f27f8c6647e40375e466a0857cc39c4e47575d53f1f6",
            add_b: "fcb9abd19ccfbccef88c9c39bfb3dd7b1c12266c9808992e305bc3cff566e4e4",
            expected: "9c7b758b212cd0fcecd5daa489821712e3cdea4467b560ef5ddc24ab47749a1f1ffdbbb118f4e62fcfca3371b8fbfc5b0646b83e06bfbbab5fac30ea09ea2bc76f1ea568c9be0444b2cc90517b20ca825f2d0eccd88e7175538b85d90ab390183ca6395535d34473af6b5a5b88f5a59ee7561573337ea819da0dcc3573a22974",
        },
        DrbgNoReseedKat {
            name: "hmac-drbg with-pers no-add",
            entropy: "5cacc68165a2e2ee20812f35ec73a79dbf30fd475476ac0c44fc6174cdac2b55",
            nonce: "6f885496c1e63af620becd9e71ecb824",
            personalization: "e72dd8590d4ed5295515c35ed6199e9d211b8f069b3058caa6670b96ef1208d0",
            add_a: "",
            add_b: "",
            expected: "f1012cf543f94533df27fedfbf58e5b79a3dc517a9c402bdbfc9a0c0f721f9d53faf4aafdc4b8f7a1b580fcaa52338d4bd95f58966a243cdcd3f446ed4bc546d9f607b190dd69954450d16cd0e2d6437067d8b44d19a6af7a7cfa8794e5fbd728e8fb2f2e8db5dd4ff1aa275f35886098e80ff844886060da8b1e7137846b23b",
        },
        DrbgNoReseedKat {
            name: "hmac-drbg with-pers with-add",
            entropy: "5d3286bc53a258a53ba781e2c4dcd79a790e43bbe0e89fb3eed39086be34174b",
            nonce: "c5422294b7318952ace7055ab7570abf",
            personalization: "2dba094d008e150d51c4135bb2f03dcde9cbf3468a12908a1b025c120c985b9d",
            add_a: "793a7ef8f6f0482beac542bb785c10f8b7b406a4de92667ab168ecc2cf7573c6",
            add_b: "2238cdb4e23d629fe0c2a83dd8d5144ce1a6229ef41dabe2a99ff722e510b530",
            expected: "d04678198ae7e1aeb435b45291458ffde0891560748b43330eaf866b5a6385e74c6fa5a5a44bdb284d436e98d244018d6acedcdfa2e9f499d8089e4db86ae89a6ab2d19cb705e2f048f97fb597f04106a1fa6a1416ad3d859118e079a0c319eb95686f4cbcce3b5101c7a0b010ef029c4ef6d06cdfac97efb9773891688c37cf",
        },
    ];

    // Official NIST SP 800-90A CAVP vectors with PredictionResistance = True (reseed before each generate).
    const WITH_RESEED: &[DrbgReseedKat] = &[
        DrbgReseedKat {
            name: "hmac-drbg reseed no-pers no-add",
            entropy: "9969e54b4703ff31785b879a7e5c0eae0d3e309559e9fe96b0676d49d591ea4d",
            nonce: "07d20d46d064757d3023cac2376127ab",
            personalization: "",
            reseed_a: "c60f2999100f738c10f74792676a3fc4a262d13721798046e29a295181569f54",
            add_a: "",
            reseed_b: "c11d4524c9071bd3096015fcf7bc24a607f22fa065c937658a2a77a8699089f4",
            add_b: "",
            expected: "abc015856094803a938dffd20da94843870ef935b82cfec17706b8f551b8385044235dd44b599f94b39be78dd476e0cf11309c995a7334e0a78b37bc9586235086fa3b637ba91cf8fb65efa22a589c137531aa7b2d4e2607aac27292b01c698e6e01ae679eb87c01a89c7422d4372d6d754ababb4bf896fcb1cd09d692d0283f",
        },
        DrbgReseedKat {
            name: "hmac-drbg reseed no-pers with-add",
            entropy: "2cad88b2b6a06e703de46185ccb2ddcf5e0ee030995ebdf95cc4fbc38441f17f",
            nonce: "32310770e04172c0cf91f6590cce44a4",
            personalization: "",
            reseed_a: "448bfbc5ce9e3b9da3e9642daecd994dfe373e75253e8eb585141224eca7ad7b",
            add_a: "ef6da5e6530e0d621749ab192e06327e995c3ac0c3963ab8c8cd2df2839ab5df",
            reseed_b: "afb57f69799c0b892b3015990e133698d543aa87829ace868e4a5e9525d62357",
            add_b: "44278b31ed853f0a510bd14650ac4b4971d8b426799a43511d016be68dedbb8d",
            expected: "4c7dfbe509dc5a3ac26998723c6a44cad20b197fc86117c778d1568ab828923862885e97198f77a1cb45113f5d78726a0f120aec94afc45f57c8dcc1cb092b343480012858ef5bc559f57023442209326ec4a54d91ca3a77dfdf9e75f117cef50e6fd2dc9af6ddce8e6515b4a97357a97b6cd274f68a042fa41bbd7b7261b034",
        },
        DrbgReseedKat {
            name: "hmac-drbg reseed with-pers no-add",
            entropy: "f7b90c797a4a376cdd9f5c435f5985e77f36ec1df1145a12072cbb2a0da378fc",
            nonce: "d95202986d45896e9f4a65f2f353fa35",
            personalization: "61535c5c045e784267fd0d85f2861778fa53c8e8586af67cf5c9f21a28ebb656",
            reseed_a: "130ab64f41a5d49d6a241e0260b4bb8a46a16c6ac9e234c84b5b26cdb518d459",
            add_a: "",
            reseed_b: "f7670e817ac061ac60439be60982492000dc5da8bc6636bdac8b1cab03198dfd",
            add_b: "",
            expected: "8df4e349f9ea43cc509ecb2b1124358cda2de1f5cc9315edca63610a413478d68b8bb49c2814c82ce571f6e0a6780fa21c4b570610ee0c04d3edb92124f580f962d741330200c19885ca716502223247b728d66fbbeb7c6cc25cfe9866b1450b346227c7663074c8b15d189f1c6edba172a53c733d67c1c69bd7aca7e62013cd",
        },
        DrbgReseedKat {
            name: "hmac-drbg reseed with-pers with-add",
            entropy: "4294671d493dc085b5184607d7de2ff2b6aceb734a1b026f6cfee7c5a90f03da",
            nonce: "d071544e599235d5eb38b64b551d2a6e",
            personalization: "63bc769ae1d95a98bde870e4db7776297041d37c8a5c688d4e024b78d83f4d78",
            reseed_a: "db9b4790b62336fbb9a684b82947065393eeef8f57bd2477141ad17e776dac34",
            add_a: "28848becd3f47696f124f4b14853a456156f69be583a7d4682cff8d44b39e1d3",
            reseed_b: "4a9abe80f6f522f29878bedf8245b27940a76471006fb4a4110beb4decb6c341",
            add_b: "8bfce0b7132661c3cd78175d83926f643e36f7608eec2c5dac3ddcbacc8c2182",
            expected: "e580dc969194b2b18a97478aef9d1a72390aff14562747bf080d741527a6655ce7fc135325b457483a9f9c70f91165a811cf4524b50d51199a0df3bd60d12abac27d0bf6618e6b114e05420352e23f3603dfe8a225dc19b3d1fff1dc245dc6b1df24c741744bec3f9437dbbf222df84881a457a589e7815ef132f686b760f012",
        },
    ];

    let mut checked = 0usize;
    for v in NO_RESEED {
        let mut drbg = HmacDrbg::new(
            &hex::decode(v.entropy).unwrap(),
            &hex::decode(v.nonce).unwrap(),
            &hex::decode(v.personalization).unwrap(),
        );
        let mut out = [0u8; 128];
        drbg.generate(&mut out, &hex::decode(v.add_a).unwrap())
            .unwrap();
        drbg.generate(&mut out, &hex::decode(v.add_b).unwrap())
            .unwrap();
        assert_eq!(hex::encode(out), v.expected, "CAVP KAT failed: {}", v.name);
        checked += 1;
    }

    for v in WITH_RESEED {
        let mut drbg = HmacDrbg::new(
            &hex::decode(v.entropy).unwrap(),
            &hex::decode(v.nonce).unwrap(),
            &hex::decode(v.personalization).unwrap(),
        );
        let mut out = [0u8; 128];
        drbg.reseed(
            &hex::decode(v.reseed_a).unwrap(),
            &hex::decode(v.add_a).unwrap(),
        );
        drbg.generate(&mut out, b"").unwrap();
        drbg.reseed(
            &hex::decode(v.reseed_b).unwrap(),
            &hex::decode(v.add_b).unwrap(),
        );
        drbg.generate(&mut out, b"").unwrap();
        assert_eq!(hex::encode(out), v.expected, "CAVP KAT failed: {}", v.name);
        checked += 1;
    }

    assert_eq!(checked, 8);
}

#[cfg(feature = "alloc")]
#[test]
fn test_nist_cavp_hash_drbg_sha256() {
    // Official NIST SP 800-90A CAVP vectors (drbgtestvectors.zip / OpenSSL evprand.txt),
    // Hash_DRBG(SHA-256), GenerateBits = 1024 (128 bytes).
    const NO_RESEED: &[DrbgNoReseedKat] = &[
        DrbgNoReseedKat {
            name: "hash-drbg no-pers no-add",
            entropy: "a65ad0f345db4e0effe875c3a2e71f42c7129d620ff5c119a9ef55f05185e0fb",
            nonce: "8581f9317517276e06e9607ddbcbcc2e",
            personalization: "",
            add_a: "",
            add_b: "",
            expected: "d3e160c35b99f340b2628264d1751060e0045da383ff57a57d73a673d2b8d80daaf6a6c35a91bb4579d73fd0c8fed111b0391306828adfed528f018121b3febdc343e797b87dbb63db1333ded9d1ece177cfa6b71fe8ab1da46624ed6415e51ccde2c7ca86e283990eeaeb91120415528b2295910281b02dd431f4c9f70427df",
        },
        DrbgNoReseedKat {
            name: "hash-drbg with-pers no-add",
            entropy: "dfeabab904bfe93a37bb5b1ea4a696f881ab5ab4be87ffbf2d4e8cdfaabb37fd",
            nonce: "a2d458b475053a0346b57fc518849ba1",
            personalization: "d15d5d9a4a3a41877b4ea98dbda5079ee393f6ab24105dbd70f5bf145772b15c",
            add_a: "",
            add_b: "",
            expected: "86d8c63ed4a8a19f3429b4dd57ede5ca573e861712e631400645ceee763c37cf950bdcc4d9c886ead3f0f1bf46a63bf22bd2eb39b2dac61d2e8c8f29e26045b3db56b2265adc8152d4f736c09ee90364a1e265eb5e77b0c5988c8fa52717fd33b6da760e78f2a7c27065227c47ac2134b95b7dadbf96e4ea2dad78ef200e174b",
        },
    ];

    const WITH_RESEED: &[DrbgReseedKat] = &[
        DrbgReseedKat {
            name: "hash-drbg reseed no-pers no-add",
            entropy: "4a4e743f877ea6e94e545a56ccb5a1f99efc7eb1e8191929152a56d41dc92425",
            nonce: "33b7ab9356acf7da03d3d6773b61f8d9",
            personalization: "",
            reseed_a: "2e148f9269d00a162e897a91f3aca46fed1e2adbab4f848218f288650dab8b1e",
            add_a: "",
            reseed_b: "2566475353ec8ced47d03b76fca779d0668c95136cf7866259d9e3b7e0d1f74f",
            add_b: "",
            expected: "924b74d6ba3d56dffc0de00711e3010ccbdb730718743f0cc0631931434b0ffc4ad6d5ef96fd81f16e51a10206f674987d1b52f0cf15d294c98bc4a877f4716c0ff2c2484d3f057eafd09154874aa2a213a2641da1a3d7be6988616b6bb483cd9213ed750858ce85811b8f708dcfd607b383eda845c87f60084db7a0500643b1",
        },
        DrbgReseedKat {
            name: "hash-drbg reseed no-pers with-add",
            entropy: "e6cb69220ef01bb23f8879a508be049ec7e8dacb898e2ddb75cef6bcc5a84a3f",
            nonce: "4429e3d890f2b6ef9a36f21286e9c885",
            personalization: "",
            reseed_a: "aaecb8f54221c7176e2dd941625bf84eb79e9c53c8d1a5569a33dcb4c198e627",
            add_a: "46f518eabcf170eae6ab571432269e874dff27a66f2c2f792a695b4f68678e3c",
            reseed_b: "c72ef4489b151dbd6e8214887d3ddc48043e21a4ede40fe6f1ecbcd5f5641be5",
            add_b: "0aabce2b5bafc3314db0605d85b80edf9561a0e2e8d4e408d53f551cea6a558b",
            expected: "8a5b386266528ee2d5e197f636748ea878508a1a0b805473f44cc60f8bddfc57387dc958ac51b3fabf077b8939d21c9424a663c5b0873c7977ca2ce447699a9e39e1ba5e51c6619127e9f18bb6abc2d1831d95bf34f4f81da6c79eda485944b4f7043e4639f6bc8855c1c017cbed40e3bca2eac4c45ebfc69f7a8189e76f51c7",
        },
        DrbgReseedKat {
            name: "hash-drbg reseed with-pers no-add",
            entropy: "5314e6405ceb2b26b4034502aea394850570650ab622c41090d0c15414a5a7e0",
            nonce: "1ac01cf36c44bf789e53a0d6456d12ce",
            personalization: "8f09e95ad10aa3c2d3f8468e70ecfa373a3461de7a5002bd837d35a607dcfc30",
            reseed_a: "7dac9bba1000dde15e3d9099e1d7824b54d8e6241be478435aad647539c72d58",
            add_a: "",
            reseed_b: "722ed3424e3b586ddea0d37b6318ecd549667086b5e63e35ff85a734c4666b31",
            add_b: "",
            expected: "c90b12cba054c272e05686ce79b48fbab4059db8311f9b39ad7e5e4f72b586354cceeb3adec29508396aeeb66cba471f208f28f49306c9501e1fcf221b1a05ded54a64cef14b617f9fb476a370984308f62ab586b11b58b5a95aadca1de8c92c1ed9ae5894fe7ed4ccd9887d666382cbcf7535c78e5cecbb0b1b97b43f59b97d",
        },
        DrbgReseedKat {
            name: "hash-drbg reseed with-pers with-add",
            entropy: "29e1a42709b7e84dbe50788fbad8cb609c127eec3262636a513fd9059fb8bae4",
            nonce: "f3a521f28dffbd97574c405b69b636ad",
            personalization: "c99a1147d8db401f4fcf763867296758e26404a30a4a9fa496a717f21f5d749b",
            reseed_a: "d5266c01e10d72dd7e8a3bf717cccb8f643ca233314e3e74f106f46b090e5c73",
            add_a: "17254ea392aead0dc94992d867813497d3fd6dc7669667150afe6c28a2b89946",
            reseed_b: "c7e5f03d26bdf9553338e64ba64ce5b5751b04f9c69992221495f2227b9799d0",
            add_b: "157dde59ceb2c662c8665fbe623ec75873fd0c5ccce79a9f5b7098ec8ed77b67",
            expected: "e304de9ffd885cf917ead78f05939b8cf54709fc2d0c799a98b543486337204477b1060bceae2a22f7ff42b6cb4b4bc0610ae2b67558a7c54b65e45bb9f1a86981b74705b48cdbf7d8decf87868267bd948e9394aa4357f8dbbf30612a0eb5b131884c220e442d36778e8d74091d8a27c070fe690469e07f3aabeef7c629bfab",
        },
    ];

    let mut checked = 0usize;
    for v in NO_RESEED {
        let mut drbg = HashDrbg::new(
            &hex::decode(v.entropy).unwrap(),
            &hex::decode(v.nonce).unwrap(),
            &hex::decode(v.personalization).unwrap(),
        );
        let mut out = [0u8; 128];
        drbg.generate(&mut out, &hex::decode(v.add_a).unwrap())
            .unwrap();
        drbg.generate(&mut out, &hex::decode(v.add_b).unwrap())
            .unwrap();
        assert_eq!(hex::encode(out), v.expected, "CAVP KAT failed: {}", v.name);
        checked += 1;
    }

    for v in WITH_RESEED {
        let mut drbg = HashDrbg::new(
            &hex::decode(v.entropy).unwrap(),
            &hex::decode(v.nonce).unwrap(),
            &hex::decode(v.personalization).unwrap(),
        );
        let mut out = [0u8; 128];
        drbg.reseed(
            &hex::decode(v.reseed_a).unwrap(),
            &hex::decode(v.add_a).unwrap(),
        );
        drbg.generate(&mut out, b"").unwrap();
        drbg.reseed(
            &hex::decode(v.reseed_b).unwrap(),
            &hex::decode(v.add_b).unwrap(),
        );
        drbg.generate(&mut out, b"").unwrap();
        assert_eq!(hex::encode(out), v.expected, "CAVP KAT failed: {}", v.name);
        checked += 1;
    }

    assert_eq!(checked, 6);
}

#[cfg(feature = "alloc")]
#[test]
fn test_nist_cavp_hash_drbg_sha256_generate_additional_input() {
    // Official NIST SP 800-90A CAVP vectors exercising non-empty additional_input
    // during Hash_DRBG_Generate (SP 800-90A §10.1.1.4 step 2: w = Hash(0x02 || V || additional);
    // V = (V + w) mod 2^seedlen).
    const CASES: &[DrbgNoReseedKat] = &[
        DrbgNoReseedKat {
            name: "hash-drbg no-pers with-add",
            entropy: "9b6d88373841458da926cc51f83922d363f0f80f90a2f5505c04033824ef7385",
            nonce: "82b21ff47bb5e1b33288b22f3856886b",
            personalization: "",
            add_a: "45d21d94ae1ea460857b50b5b240d943d42160e4c12377e0f817b79e92530bc1",
            add_b: "ea432e31cc94c20d66fb13d1ef42a5f62b024134fc635aa1279a6179204731ca",
            expected: "3d23d0fc03936766a1e1330393e8ff6211149f3d0758db038da1c833ca8e5265c2a9ff6c8e0836904c5fcd3e61b1c77d613dc6bdaf6437573a618e3e75e455338a7f9a41300da8fd2da408cf095ff7eae1686d60ce9c2f547d0515da91600201c8374b7af8a5f49a6381aaca394c65d451341a0ae1546cd57e0d9167a6b5397d",
        },
        DrbgNoReseedKat {
            name: "hash-drbg with-pers with-add",
            entropy: "68c43a008fe46a823d260a9d7fa388fb9e401f0197e7e758a744b4babb3f4651",
            nonce: "eb6825777856331884aaf3751b3e4006",
            personalization: "23ce0d32cbf2d26467f0d62acff1a3acbaa6d2746dc3ee7aa9d32c880788afc8",
            add_a: "a31b9f13b58d4fa2f8d8ac42b62a207ff647339a146bd8b268b33d4aff57adbd",
            add_b: "d34fc6504eca4b568193c75357b0d3821a48c77ff80d6dbd21c6cf045ff489cf",
            expected: "abb4ecbacd4e8fa943c7221aed433861c3b203232657ec4c417d021f905d911db1058ff1e11e272232482ec96bae7cb4efc135502dbe41724077077f6de79b713670c385d04644e1281c3e582e0016255abbe5f8c06d0de57160559f0c08f7fb5be3563c649966190f8d3261364447537de2c7371c6e8c308933d27145bf90ab",
        },
    ];

    for v in CASES {
        let mut drbg = HashDrbg::new(
            &hex::decode(v.entropy).unwrap(),
            &hex::decode(v.nonce).unwrap(),
            &hex::decode(v.personalization).unwrap(),
        );
        let mut out = [0u8; 128];
        drbg.generate(&mut out, &hex::decode(v.add_a).unwrap())
            .unwrap();
        drbg.generate(&mut out, &hex::decode(v.add_b).unwrap())
            .unwrap();
        assert_eq!(hex::encode(out), v.expected, "CAVP KAT failed: {}", v.name);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn test_golden_drbg() {
    let mut checked = 0usize;

    // HMAC-DRBG determinism: same seed → same two successive blocks.
    {
        let e = [0x01u8; 32];
        let n = [0x02u8; 16];
        let mut a = HmacDrbg::new(&e, &n, b"test");
        let mut b = HmacDrbg::new(&e, &n, b"test");
        let mut oa = [0u8; 64];
        let mut ob = [0u8; 64];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_eq!(oa, ob, "HMAC-DRBG determinism block 1");
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_eq!(oa, ob, "HMAC-DRBG determinism block 2");
        checked += 1;
    }

    // HMAC-DRBG reseed changes output.
    {
        let e = [0x01u8; 32];
        let n = [0x02u8; 16];
        let mut a = HmacDrbg::new(&e, &n, b"");
        let mut b = HmacDrbg::new(&e, &n, b"");
        b.reseed(&[0xAAu8; 32], b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_ne!(oa, ob, "HMAC-DRBG reseed must change output");
        checked += 1;
    }

    // HMAC-DRBG additional input changes output.
    {
        let e = [0x01u8; 32];
        let n = [0x02u8; 16];
        let mut a = HmacDrbg::new(&e, &n, b"");
        let mut b = HmacDrbg::new(&e, &n, b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"extra").unwrap();
        assert_ne!(oa, ob, "HMAC-DRBG additional input must change output");
        checked += 1;
    }

    // Hash-DRBG determinism.
    {
        let e = [0x03u8; 32];
        let n = [0x04u8; 16];
        let mut a = HashDrbg::new(&e, &n, b"p");
        let mut b = HashDrbg::new(&e, &n, b"p");
        let mut oa = [0u8; 40];
        let mut ob = [0u8; 40];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_eq!(oa, ob, "Hash-DRBG determinism");
        checked += 1;
    }

    // Hash-DRBG reseed changes output.
    {
        let e = [0x03u8; 32];
        let n = [0x04u8; 16];
        let mut a = HashDrbg::new(&e, &n, b"");
        let mut b = HashDrbg::new(&e, &n, b"");
        b.reseed(&[0x55u8; 32], b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_ne!(oa, ob, "Hash-DRBG reseed must change output");
        checked += 1;
    }

    // Hash-DRBG distinct entropy → distinct streams.
    {
        let mut a = HashDrbg::new(&[1u8; 32], &[2u8; 16], b"");
        let mut b = HashDrbg::new(&[9u8; 32], &[8u8; 16], b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_ne!(oa, ob, "Hash-DRBG distinct entropy");
        checked += 1;
    }

    assert!(checked >= 2, "only {checked} DRBG cases verified");
}

// PBES2 — roundtrip AES-128-CBC / AES-256-CBC / 3DES-CBC + wrong-password
// reject. In-module tests are roundtrip-only (no published ciphertext vector).

#[cfg(all(feature = "password", feature = "alloc"))]
#[test]
fn test_golden_pbes2() {
    fn kdf_sha256(iter: u32) -> Pbes2Kdf {
        Pbes2Kdf::Pbkdf2 {
            hash: HashId::Sha256,
            iterations: iter,
        }
    }

    let mut checked = 0usize;

    // AES-128-CBC roundtrip.
    {
        let pass = b"correct horse battery staple";
        let salt = [0x11u8; 8];
        let pt = b"attack at dawn";
        let ct = pbes2_encrypt(pass, &salt, &kdf_sha256(1000), Pbes2Cipher::Aes128Cbc, pt).unwrap();
        assert!(ct.len() > 16);
        let got =
            pbes2_decrypt(pass, &salt, &kdf_sha256(1000), Pbes2Cipher::Aes128Cbc, &ct).unwrap();
        assert_eq!(got, pt);
        checked += 1;
    }

    // AES-256-CBC roundtrip.
    {
        let pass = b"password";
        let salt = [0x22u8; 16];
        let pt = b"hello world, this is a longer plaintext for AES-256-CBC!!";
        let ct = pbes2_encrypt(pass, &salt, &kdf_sha256(500), Pbes2Cipher::Aes256Cbc, pt).unwrap();
        let got =
            pbes2_decrypt(pass, &salt, &kdf_sha256(500), Pbes2Cipher::Aes256Cbc, &ct).unwrap();
        assert_eq!(got, pt);
        checked += 1;
    }

    // 3DES-CBC roundtrip.
    {
        let pass = b"3des-pass";
        let salt = [0x33u8; 8];
        let pt = b"short";
        let ct = pbes2_encrypt(pass, &salt, &kdf_sha256(200), Pbes2Cipher::DesEde3Cbc, pt).unwrap();
        let got =
            pbes2_decrypt(pass, &salt, &kdf_sha256(200), Pbes2Cipher::DesEde3Cbc, &ct).unwrap();
        assert_eq!(got, pt);
        checked += 1;
    }

    // Wrong password must be rejected.
    {
        let salt = [0x44u8; 8];
        let pt = b"secret data";
        let ct =
            pbes2_encrypt(b"right", &salt, &kdf_sha256(50), Pbes2Cipher::Aes128Cbc, pt).unwrap();
        assert!(
            pbes2_decrypt(
                b"wrong",
                &salt,
                &kdf_sha256(50),
                Pbes2Cipher::Aes128Cbc,
                &ct
            )
            .is_err(),
            "wrong password must fail"
        );
        checked += 1;
    }

    assert!(checked >= 3, "only {checked} PBES2 cases verified");
}
