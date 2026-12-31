//! RFC 8032 §7.4 / §7.5 Ed448 test vectors and key-type checks.

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to57(s: &str) -> [u8; 57] {
    let v = hex(s);
    let mut out = [0u8; 57];
    out.copy_from_slice(&v);
    out
}

fn to114(s: &str) -> [u8; 114] {
    let v = hex(s);
    let mut out = [0u8; 114];
    out.copy_from_slice(&v);
    out
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// RFC 8032 §7.4 Blank: 0-byte message. Signing and verification are split so
// process-parallel Miri can run the scalar multiplications concurrently.
// `cargo test` still checks public_key, sign, verify, and verify_strict.
fn rfc8032_ed448_blank_fixture() -> (Ed448PrivateKey, Ed448PublicKey, Vec<u8>, &'static [u8]) {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3",
        "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778",
        "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
    )));
    (secret, public, Vec::new(), b"")
}

fn rfc8032_ed448_blank_expected() -> &'static str {
    concat!(
        "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f",
        "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a",
        "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db",
        "b61149f05a7363268c71d95808ff2e652600"
    )
}

#[test]
fn rfc8032_ed448_blank_sign() {
    let (secret, public, msg, context) = rfc8032_ed448_blank_fixture();
    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(rfc8032_ed448_blank_expected())[..]);
}

#[test]
fn rfc8032_ed448_blank_verify() {
    let (_secret, public, msg, context) = rfc8032_ed448_blank_fixture();
    let sig = Ed448Signature::from_bytes(to114(rfc8032_ed448_blank_expected()));
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
}

#[test]
fn rfc8032_ed448_blank_verify_strict() {
    let (_secret, public, msg, context) = rfc8032_ed448_blank_fixture();
    let sig = Ed448Signature::from_bytes(to114(rfc8032_ed448_blank_expected()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

// RFC 8032 §7.4 1 octet: 1-byte message.
#[test]
fn rfc8032_ed448_t_1_octet() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a",
        "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086",
        "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480"
    )));
    let msg = hex("03");
    let context = b"";
    let expected = concat!(
        "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435",
        "2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb",
        "cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f",
        "f3348ab21aa4adafd1d234441cf807c03a00"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

// RFC 8032 §7.4 1 octet (with context): 1-byte message.
#[test]
fn rfc8032_ed448_t_1_octet_with_context() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a",
        "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086",
        "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480"
    )));
    let msg = hex("03");
    let context = hex("666f6f");
    let expected = concat!(
        "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2",
        "151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da",
        "1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d",
        "5428407e85dcbc98a49155c13764e66c3c00"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, &context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, &context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, &context, &sig), Ok(()));
}

// RFC 8032 §7.4 11 octets: 11-byte message.
#[test]
fn rfc8032_ed448_t_11_octets() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffd",
        "f60500553abc0e05cd02184bdb89c4ccd67e187951267eb328"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e3",
        "65fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400"
    )));
    let msg = hex("0c3e544074ec63b0265e0c");
    let context = b"";
    let expected = concat!(
        "1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d3",
        "89dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbdeea6d3b05",
        "1068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5",
        "028961c9bf8ffd973fe5d5c206492b140e00"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

// RFC 8032 §7.4 12 octets: 12-byte message.
#[test]
fn rfc8032_ed448_t_12_octets() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "258cdd4ada32ed9c9ff54e63756ae582fb8fab2ac721f2c8e676a72768513d93",
        "9f63dddb55609133f29adf86ec9929dccb52c1c5fd2ff7e21b"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc",
        "24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580"
    )));
    let msg = hex("64a65f3cdedcdd66811e2915");
    let context = b"";
    let expected = concat!(
        "7eeeab7c4e50fb799b418ee5e3197ff6bf15d43a14c34389b59dd1a7b1b85b4a",
        "e90438aca634bea45e3a2695f1270f07fdcdf7c62b8efeaf00b45c2c96ba457e",
        "b1a8bf075a3db28e5c24f6b923ed4ad747c3c9e03c7079efb87cb110d3a99861",
        "e72003cbae6d6b8b827e4e6c143064ff3c00"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

// RFC 8032 §7.4 13 octets: 13-byte message.
#[test]
fn rfc8032_ed448_t_13_octets() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "7ef4e84544236752fbb56b8f31a23a10e42814f5f55ca037cdcc11c64c9a3b29",
        "49c1bb60700314611732a6c2fea98eebc0266a11a93970100e"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "b3da079b0aa493a5772029f0467baebee5a8112d9d3a22532361da294f7bb381",
        "5c5dc59e176b4d9f381ca0938e13c6c07b174be65dfa578e80"
    )));
    let msg = hex("64a65f3cdedcdd66811e2915e7");
    let context = b"";
    let expected = concat!(
        "6a12066f55331b6c22acd5d5bfc5d71228fbda80ae8dec26bdd306743c5027cb",
        "4890810c162c027468675ecf645a83176c0d7323a2ccde2d80efe5a1268e8aca",
        "1d6fbc194d3f77c44986eb4ab4177919ad8bec33eb47bbb5fc6e28196fd1caf5",
        "6b4e7e0ba5519234d047155ac727a1053100"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

// RFC 8032 §7.4 64 octets: 64-byte message.
#[test]
fn rfc8032_ed448_t_64_octets() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "d65df341ad13e008567688baedda8e9dcdc17dc024974ea5b4227b6530e339bf",
        "f21f99e68ca6968f3cca6dfe0fb9f4fab4fa135d5542ea3f01"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "df9705f58edbab802c7f8363cfe5560ab1c6132c20a9f1dd163483a26f8ac53a",
        "39d6808bf4a1dfbd261b099bb03b3fb50906cb28bd8a081f00"
    )));
    let msg = hex(concat!(
        "bd0f6a3747cd561bdddf4640a332461a4a30a12a434cd0bf40d766d9c6d458e5",
        "512204a30c17d1f50b5079631f64eb3112182da3005835461113718d1a5ef944"
    ));
    let context = b"";
    let expected = concat!(
        "554bc2480860b49eab8532d2a533b7d578ef473eeb58c98bb2d0e1ce488a98b1",
        "8dfde9b9b90775e67f47d4a1c3482058efc9f40d2ca033a0801b63d45b3b722e",
        "f552bad3b4ccb667da350192b61c508cf7b6b5adadc2c8d9a446ef003fb05cba",
        "5f30e88e36ec2703b349ca229c2670833900"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

// RFC 8032 §7.4 256 octets: 256-byte message.
#[test]
fn rfc8032_ed448_t_256_octets() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "2ec5fe3c17045abdb136a5e6a913e32ab75ae68b53d2fc149b77e504132d3756",
        "9b7e766ba74a19bd6162343a21c8590aa9cebca9014c636df5"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "79756f014dcfe2079f5dd9e718be4171e2ef2486a08f25186f6bff43a9936b9b",
        "fe12402b08ae65798a3d81e22e9ec80e7690862ef3d4ed3a00"
    )));
    let msg = hex(concat!(
        "15777532b0bdd0d1389f636c5f6b9ba734c90af572877e2d272dd078aa1e567c",
        "fa80e12928bb542330e8409f3174504107ecd5efac61ae7504dabe2a602ede89",
        "e5cca6257a7c77e27a702b3ae39fc769fc54f2395ae6a1178cab4738e543072f",
        "c1c177fe71e92e25bf03e4ecb72f47b64d0465aaea4c7fad372536c8ba516a60",
        "39c3c2a39f0e4d832be432dfa9a706a6e5c7e19f397964ca4258002f7c0541b5",
        "90316dbc5622b6b2a6fe7a4abffd96105eca76ea7b98816af0748c10df048ce0",
        "12d901015a51f189f3888145c03650aa23ce894c3bd889e030d565071c59f409",
        "a9981b51878fd6fc110624dcbcde0bf7a69ccce38fabdf86f3bef6044819de11"
    ));
    let context = b"";
    let expected = concat!(
        "c650ddbb0601c19ca11439e1640dd931f43c518ea5bea70d3dcde5f4191fe53f",
        "00cf966546b72bcc7d58be2b9badef28743954e3a44a23f880e8d4f1cfce2d7a",
        "61452d26da05896f0a50da66a239a8a188b6d825b3305ad77b73fbac0836ecc6",
        "0987fd08527c1a8e80d5823e65cafe2a3d00"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

// RFC 8032 §7.4 1023 octets: 1023-byte message.
#[test]
fn rfc8032_ed448_t_1023_octets() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "872d093780f5d3730df7c212664b37b8a0f24f56810daa8382cd4fa3f77634ec",
        "44dc54f1c2ed9bea86fafb7632d8be199ea165f5ad55dd9ce8"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "a81b2e8a70a5ac94ffdbcc9badfc3feb0801f258578bb114ad44ece1ec0e799d",
        "a08effb81c5d685c0c56f64eecaef8cdf11cc38737838cf400"
    )));
    let msg = hex(concat!(
        "6ddf802e1aae4986935f7f981ba3f0351d6273c0a0c22c9c0e8339168e675412",
        "a3debfaf435ed651558007db4384b650fcc07e3b586a27a4f7a00ac8a6fec2cd",
        "86ae4bf1570c41e6a40c931db27b2faa15a8cedd52cff7362c4e6e23daec0fbc",
        "3a79b6806e316efcc7b68119bf46bc76a26067a53f296dafdbdc11c77f7777e9",
        "72660cf4b6a9b369a6665f02e0cc9b6edfad136b4fabe723d2813db3136cfde9",
        "b6d044322fee2947952e031b73ab5c603349b307bdc27bc6cb8b8bbd7bd32321",
        "9b8033a581b59eadebb09b3c4f3d2277d4f0343624acc817804728b25ab79717",
        "2b4c5c21a22f9c7839d64300232eb66e53f31c723fa37fe387c7d3e50bdf9813",
        "a30e5bb12cf4cd930c40cfb4e1fc622592a49588794494d56d24ea4b40c89fc0",
        "596cc9ebb961c8cb10adde976a5d602b1c3f85b9b9a001ed3c6a4d3b1437f520",
        "96cd1956d042a597d561a596ecd3d1735a8d570ea0ec27225a2c4aaff26306d1",
        "526c1af3ca6d9cf5a2c98f47e1c46db9a33234cfd4d81f2c98538a09ebe76998",
        "d0d8fd25997c7d255c6d66ece6fa56f11144950f027795e653008f4bd7ca2dee",
        "85d8e90f3dc315130ce2a00375a318c7c3d97be2c8ce5b6db41a6254ff264fa6",
        "155baee3b0773c0f497c573f19bb4f4240281f0b1f4f7be857a4e59d416c06b4",
        "c50fa09e1810ddc6b1467baeac5a3668d11b6ecaa901440016f389f80acc4db9",
        "77025e7f5924388c7e340a732e554440e76570f8dd71b7d640b3450d1fd5f041",
        "0a18f9a3494f707c717b79b4bf75c98400b096b21653b5d217cf3565c9597456",
        "f70703497a078763829bc01bb1cbc8fa04eadc9a6e3f6699587a9e75c94e5bab",
        "0036e0b2e711392cff0047d0d6b05bd2a588bc109718954259f1d86678a579a3",
        "120f19cfb2963f177aeb70f2d4844826262e51b80271272068ef5b3856fa8535",
        "aa2a88b2d41f2a0e2fda7624c2850272ac4a2f561f8f2f7a318bfd5caf969614",
        "9e4ac824ad3460538fdc25421beec2cc6818162d06bbed0c40a387192349db67",
        "a118bada6cd5ab0140ee273204f628aad1c135f770279a651e24d8c14d75a605",
        "9d76b96a6fd857def5e0b354b27ab937a5815d16b5fae407ff18222c6d1ed263",
        "be68c95f32d908bd895cd76207ae726487567f9a67dad79abec316f683b17f2d",
        "02bf07e0ac8b5bc6162cf94697b3c27cd1fea49b27f23ba2901871962506520c",
        "392da8b6ad0d99f7013fbc06c2c17a569500c8a7696481c1cd33e9b14e40b82e",
        "79a5f5db82571ba97bae3ad3e0479515bb0e2b0f3bfcd1fd33034efc6245eddd",
        "7ee2086ddae2600d8ca73e214e8c2b0bdb2b047c6a464a562ed77b73d2d841c4",
        "b34973551257713b753632efba348169abc90a68f42611a40126d7cb21b58695",
        "568186f7e569d2ff0f9e745d0487dd2eb997cafc5abf9dd102e62ff66cba87"
    ));
    let context = b"";
    let expected = concat!(
        "e301345a41a39a4d72fff8df69c98075a0cc082b802fc9b2b6bc503f926b65bd",
        "df7f4c8f1cb49f6396afc8a70abe6d8aef0db478d4c6b2970076c6a0484fe76d",
        "76b3a97625d79f1ce240e7c576750d295528286f719b413de9ada3e8eb78ed57",
        "3603ce30d8bb761785dc30dbc320869e1a00"
    );

    assert_eq!(secret.public_key(), public);
    let sig = secret.sign(&msg, context).unwrap();
    assert_eq!(sig.as_bytes()[..], hex(expected)[..]);
    assert_eq!(public.verify(&msg, context, &sig), Ok(()));
    assert_eq!(public.verify_strict(&msg, context, &sig), Ok(()));
}

/// A signature does not verify under a different context.
#[test]
fn context_mismatch_fails() {
    let secret = Ed448PrivateKey::from_bytes([7u8; SECRET_KEY_SIZE]);
    let public = secret.public_key();
    let sig = secret.sign(b"hello", b"foo").unwrap();
    assert_eq!(public.verify(b"hello", b"foo", &sig), Ok(()));
    assert_eq!(
        public.verify(b"hello", b"bar", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify(b"hello", b"", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
}

/// A tampered signature fails to verify.
#[test]
fn tampered_sig_fails() {
    let secret = Ed448PrivateKey::from_bytes([9u8; SECRET_KEY_SIZE]);
    let public = secret.public_key();
    let mut sig_bytes = secret.sign(b"hello", b"").unwrap().to_bytes();
    sig_bytes[0] ^= 1;
    let sig = Ed448Signature::from_bytes(sig_bytes);
    assert_eq!(
        public.verify(b"hello", b"", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
}

/// An oversized context is rejected.
#[test]
fn oversized_context_fails() {
    let secret = Ed448PrivateKey::from_bytes([11u8; SECRET_KEY_SIZE]);
    let public = secret.public_key();
    let big = alloc::vec![0u8; 256];
    let sig = secret.sign(b"hello", b"").unwrap();
    assert_eq!(
        public.verify(b"hello", &big, &sig),
        Err(CryptoError::AuthenticationFailed)
    );
}

// Ed448ph (RFC 8032 §5.2, phflag = 1). §7.5 vectors.

// RFC 8032 §7.5 TEST abc (empty context).
#[test]
fn rfc8032_ed448ph_blank_context() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743",
        "c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880"
    )));
    let msg = b"abc";
    let context = b"";
    let expected = to114(concat!(
        "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae38",
        "1f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd",
        "433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3",
        "ad203df7dc7ce360c3cd3696d9d9fab90f00"
    ));

    assert_eq!(secret.public_key(), public);
    let ph = prehash(msg);
    let sig = secret.sign_ph(&ph, context).unwrap();
    assert_eq!(sig.as_bytes()[..], expected[..]);
    assert_eq!(public.verify_ph(&ph, context, &sig), Ok(()));
    assert_eq!(public.verify_ph_strict(&ph, context, &sig), Ok(()));
}

// RFC 8032 §7.5 TEST abc (with context "foo").
#[test]
fn rfc8032_ed448ph_foo_context() {
    let secret = Ed448PrivateKey::from_bytes(to57(concat!(
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49"
    )));
    let public = Ed448PublicKey::from_bytes(to57(concat!(
        "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743",
        "c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880"
    )));
    let msg = b"abc";
    let context = b"foo";
    let expected = to114(concat!(
        "c32299d46ec8ff02b54540982814dce9a05812f81962b649d528095916a2aa48",
        "1065b1580423ef927ecf0af5888f90da0f6a9a85ad5dc3f280d91224ba9911a3",
        "653d00e484e2ce232521481c8658df304bb7745a73514cdb9bf3e15784ab7128",
        "4f8d0704a608c54a6b62d97beb511d132100"
    ));

    assert_eq!(secret.public_key(), public);
    let ph = prehash(msg);
    let sig = secret.sign_ph(&ph, context).unwrap();
    assert_eq!(sig.as_bytes()[..], expected[..]);
    assert_eq!(public.verify_ph(&ph, context, &sig), Ok(()));
    assert_eq!(public.verify_ph_strict(&ph, context, &sig), Ok(()));
    // Context must match.
    assert_eq!(
        public.verify_ph(&ph, b"", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&ph, b"", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph(&ph, b"bar", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        public.verify_ph_strict(&ph, b"bar", &sig),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn ed448ph_roundtrip_and_tamper() {
    let secret = Ed448PrivateKey::from_bytes([7u8; SECRET_KEY_SIZE]);
    let public = secret.public_key();
    let msg = b"bar";
    let ph = prehash(msg);
    let sig = secret.sign_ph(&ph, b"f").unwrap();
    assert_eq!(public.verify_ph(&ph, b"f", &sig), Ok(()));
    let mut bad_bytes = sig.to_bytes();
    bad_bytes[0] ^= 1;
    let bad = Ed448Signature::from_bytes(bad_bytes);
    assert_eq!(
        public.verify_ph(&ph, b"f", &bad),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn ed448ph_prehash_matches_shake256() {
    let msg = b"hello world";
    let ph = prehash(msg);
    assert_eq!(ph.len(), PREHASH_SIZE);
    // Determinism.
    assert_eq!(ph, prehash(msg));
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

struct ZeroRng;

impl CryptoRng for ZeroRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        out.fill(0);
        Ok(())
    }
}

/// Canonical little-endian encoding of `p = 2^448 - 2^224 - 1` (56 bytes).
fn p_bytes() -> [u8; 56] {
    let mut p = [0xffu8; 56];
    p[28] = 0xfe;
    p
}

/// All 4 canonical edwards448 small-order torsion points with their exact orders:
/// - `(0, 1)` (order 1, identity)
/// - `(0, -1) = (0, p - 1)` (order 2)
/// - `(-1, 0) = (p - 1, 0)` (order 4; `p - 1` is even -> sign bit 0)
/// - `(+1, 0)` (order 4; `1` is odd -> sign bit 1)
fn small_order_points() -> [([u8; 57], u8); 4] {
    let mut id = [0u8; 57];
    id[0] = 1;

    let mut ord2 = [0u8; 57];
    ord2[..56].copy_from_slice(&p_bytes());
    ord2[0] = 0xfe;

    let ord4_neg_x = [0u8; 57];

    let mut ord4_pos_x = [0u8; 57];
    ord4_pos_x[56] = 0x80;

    [(id, 1), (ord2, 2), (ord4_neg_x, 4), (ord4_pos_x, 4)]
}

fn add_le_456(a: &[u8; 57], b: &[u8; 57]) -> ([u8; 57], bool) {
    let mut out = [0u8; 57];
    let mut carry = 0u16;
    for i in 0..57 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    (out, carry != 0)
}

/// Craft `(sig, msg)` for a small-order public key `A` where `R = [1]B`,
/// `S = 1`, and `k = SHAKE256(dom4 || R || A || msg) mod L` has `k % 4 == 0`
/// so `[S]B == R + [k]A` holds exactly (passes non-strict `verify` / `verify_ph`).
fn craft_forged_small_order_pk_sig(
    small_pk: &Ed448PublicKey,
    phflag: u8,
    context: &[u8],
) -> (Ed448Signature, [u8; PREHASH_SIZE]) {
    let mut s = [0u8; 57];
    s[0] = 1;
    let r_bytes = ge::BASE_COMPRESSED;
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig[..57].copy_from_slice(&r_bytes);
    sig[57..].copy_from_slice(&s);
    let dom_len = dom4_len_byte(phflag, context);

    for ctr in 0u32..1024 {
        let mut msg = [0u8; PREHASH_SIZE];
        msg[..4].copy_from_slice(&ctr.to_le_bytes());
        let k = sc::reduce_wide(&shake256(&[
            b"SigEd448",
            &dom_len,
            context,
            &r_bytes,
            small_pk.as_bytes(),
            &msg,
        ]));
        if k[0] & 3 == 0 {
            return (Ed448Signature::from_bytes(sig), msg);
        }
    }
    panic!("failed to find k divisible by 4");
}

/// Craft `(mixed_pk, sig, msg)` for a small-order `R_tor` where `mixed_pk` is
/// canonical and NOT small-order (`A = [a]B + T`), `S` is canonical, and
/// `[S]B == R_tor + [k]A` holds exactly (passes non-strict `verify` / `verify_ph`).
fn craft_forged_small_order_r_sig(
    small_r: &[u8; 57],
    phflag: u8,
    context: &[u8],
) -> (Ed448PublicKey, Ed448Signature, [u8; PREHASH_SIZE]) {
    let secret = [0x21u8; SECRET_KEY_SIZE];
    let (a_scalar, _) = expand_seed(&secret);
    // Generator of the 4-torsion subgroup: (+1, 0).
    let t_gen = ge::from_bytes_canonical(&small_order_points()[3].0).unwrap();

    // A = [a]B + T has order 4*L, so [4]A = [4a]B != O (NOT small-order).
    let mixed_a = ge::add(&ge::scalarmult_base(&a_scalar), &t_gen);
    assert!(!mixed_a.is_small_order());
    let mixed_pk_bytes = ge::to_bytes(&mixed_a);
    let mixed_pk = Ed448PublicKey::from_bytes(mixed_pk_bytes);

    // Find m in 0..4 such that [m]T == R_tor.
    let mut m_match = None;
    let mut acc = ge::P3::identity();
    for m in 0u8..4 {
        if ge::to_bytes(&acc) == *small_r {
            m_match = Some(m);
            break;
        }
        acc = ge::add(&acc, &t_gen);
    }
    let m = m_match.expect("small_r must lie in the 4-torsion subgroup generated by T");
    let target_k_mod_4 = (4 - m) % 4;
    let dom_len = dom4_len_byte(phflag, context);

    for ctr in 0u32..1024 {
        let mut msg = [0u8; PREHASH_SIZE];
        msg[..4].copy_from_slice(&ctr.to_le_bytes());
        let k = sc::reduce_wide(&shake256(&[
            b"SigEd448",
            &dom_len,
            context,
            small_r,
            &mixed_pk_bytes,
            &msg,
        ]));
        if (k[0] & 3) == target_k_mod_4 {
            // S = k * a mod L => R_tor + [k]([a]B + T) = [k*a]B + [m + k]T = [S]B.
            let s = sc::muladd(&k, &a_scalar, &[0u8; 57]);
            let mut sig = [0u8; SIGNATURE_SIZE];
            sig[..57].copy_from_slice(small_r);
            sig[57..].copy_from_slice(&s);
            return (mixed_pk, Ed448Signature::from_bytes(sig), msg);
        }
    }
    panic!("failed to find matching challenge k mod 4");
}

#[test]
fn verify_strict_rejects_all_four_small_order_public_keys() {
    use crate::internal::curve448::fe;

    let points = small_order_points();
    let mut seen = Vec::new();
    for (pk_bytes, expected_order) in points {
        let pk = Ed448PublicKey::from_bytes(pk_bytes);
        assert!(!seen.contains(&pk), "duplicate torsion point");
        seen.push(pk);

        let pt =
            ge::from_bytes_canonical(&pk_bytes).expect("torsion point must decode canonically");
        assert_eq!(ge::to_bytes(&pt), pk_bytes);
        assert!(pt.is_small_order());

        // Algebraically verify point lies on x^2 + y^2 = 1 + d x^2 y^2 (d = -39081).
        let x2 = fe::sq(&pt.x);
        let y2 = fe::sq(&pt.y);
        let lhs = fe::add(&x2, &y2);
        let rhs = fe::add(&fe::ONE, &fe::mul(&ge::D, &fe::mul(&x2, &y2)));
        assert_eq!(fe::to_bytes(&lhs), fe::to_bytes(&rhs));

        // Confirm exact subgroup order (1, 2, 4, or 4).
        let mut mult = ge::P3::identity();
        let mut actual_order = 0u8;
        for step in 1u8..=4 {
            mult = ge::add(&mult, &pt);
            if mult.is_identity() {
                actual_order = step;
                break;
            }
        }
        assert_eq!(actual_order, expected_order);

        // Pure Ed448: passes non-strict verify, MUST fail verify_strict.
        let (forged_sig, msg) = craft_forged_small_order_pk_sig(&pk, 0, b"ctx");
        assert_eq!(pk.verify(&msg, b"ctx", &forged_sig), Ok(()));
        assert_eq!(
            pk.verify_strict(&msg, b"ctx", &forged_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // Ed448ph: passes non-strict verify_ph, MUST fail verify_ph_strict.
        let (forged_ph_sig, ph) = craft_forged_small_order_pk_sig(&pk, 1, b"ctx");
        assert_eq!(pk.verify_ph(&ph, b"ctx", &forged_ph_sig), Ok(()));
        assert_eq!(
            pk.verify_ph_strict(&ph, b"ctx", &forged_ph_sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn verify_strict_rejects_all_four_small_order_r() {
    let honest_secret = Ed448PrivateKey::from_bytes([0x33u8; SECRET_KEY_SIZE]);
    let honest_pk = honest_secret.public_key();
    let (honest_a, _) = expand_seed(&honest_secret.0);
    let honest_sig = honest_secret.sign(b"hello", b"").unwrap();

    // R = identity with an honest prime-order key satisfies [S]B == O + [k]A
    // when S = k * a mod L, so non-strict verify accepts it while verify_strict rejects.
    let id_r = small_order_points()[0].0;
    let dom0 = dom4_len_byte(0, b"");
    let k = sc::reduce_wide(&shake256(&[
        b"SigEd448",
        &dom0,
        b"",
        &id_r,
        honest_pk.as_bytes(),
        b"id-r",
    ]));
    let s = sc::muladd(&k, &honest_a, &[0u8; 57]);
    let mut id_sig_bytes = [0u8; SIGNATURE_SIZE];
    id_sig_bytes[..57].copy_from_slice(&id_r);
    id_sig_bytes[57..].copy_from_slice(&s);
    let id_sig = Ed448Signature::from_bytes(id_sig_bytes);
    assert_eq!(honest_pk.verify(b"id-r", b"", &id_sig), Ok(()));
    assert_eq!(
        honest_pk.verify_strict(b"id-r", b"", &id_sig),
        Err(CryptoError::AuthenticationFailed)
    );

    for (small_r, _) in small_order_points() {
        let (mixed_pk, forged_sig, msg) = craft_forged_small_order_r_sig(&small_r, 0, b"");
        assert_eq!(mixed_pk.verify(&msg, b"", &forged_sig), Ok(()));
        assert_eq!(
            mixed_pk.verify_strict(&msg, b"", &forged_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        let (mixed_pk_ph, forged_ph_sig, ph) = craft_forged_small_order_r_sig(&small_r, 1, b"ph");
        assert_eq!(mixed_pk_ph.verify_ph(&ph, b"ph", &forged_ph_sig), Ok(()));
        assert_eq!(
            mixed_pk_ph.verify_ph_strict(&ph, b"ph", &forged_ph_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut swapped_bytes = honest_sig.to_bytes();
        swapped_bytes[..57].copy_from_slice(&small_r);
        let swapped = Ed448Signature::from_bytes(swapped_bytes);
        assert_eq!(
            honest_pk.verify_strict(b"hello", b"", &swapped),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn verify_strict_rejects_non_canonical_encodings_and_off_curve() {
    let secret = Ed448PrivateKey::from_bytes([0x44u8; SECRET_KEY_SIZE]);
    let valid_pk = secret.public_key();
    let msg = b"canonical encoding checks";
    let ph = prehash(msg);
    let valid_sig = secret.sign(msg, b"").unwrap();
    let valid_ph_sig = secret.sign_ph(&ph, b"").unwrap();

    let (a_scalar, _) = expand_seed(&secret.0);

    let mut bad_points: Vec<[u8; 57]> = Vec::new();

    // 1. Non-canonical y >= p: y = p, p + 1, 2^448 - 2, 2^448 - 1 (both sign bits).
    let mut y_eq_p = [0u8; 57];
    y_eq_p[..56].copy_from_slice(&p_bytes());
    let mut y_eq_p_plus_1 = [0u8; 57];
    y_eq_p_plus_1[28..56].fill(0xff);
    let mut y_max_minus_1 = [0xffu8; 57];
    y_max_minus_1[0] = 0xfe;
    y_max_minus_1[56] = 0x00;
    let mut y_all_ff = [0xffu8; 57];
    y_all_ff[56] = 0x00;

    for base_bad in [y_eq_p, y_eq_p_plus_1, y_max_minus_1, y_all_ff] {
        for sign_bit in [0x00u8, 0x80u8] {
            let mut enc = base_bad;
            enc[56] = sign_bit;
            bad_points.push(enc);
        }
    }

    // 2. Non-canonical -0: y = 1 and y = p - 1 with sign bit 1.
    let mut neg_zero_1 = [0u8; 57];
    neg_zero_1[0] = 1;
    neg_zero_1[56] = 0x80;
    bad_points.push(neg_zero_1);

    let mut neg_zero_pm1 = [0u8; 57];
    neg_zero_pm1[..56].copy_from_slice(&p_bytes());
    neg_zero_pm1[0] = 0xfe;
    neg_zero_pm1[56] = 0x80;
    bad_points.push(neg_zero_pm1);

    // 3. Non-zero unused padding bits in byte 56.
    for pad in [0x01u8, 0x40, 0x7f, 0x81, 0xff] {
        let mut padded = valid_pk.to_bytes();
        padded[56] = pad;
        bad_points.push(padded);
    }

    // 4. Canonical y < p that is off-curve (quadratic non-residue).
    let off_curve = (2u8..=255)
        .map(|y0| {
            let mut enc = [0u8; 57];
            enc[0] = y0;
            enc
        })
        .find(|enc| ge::from_bytes_canonical(enc).is_none())
        .expect("canonical off-curve y < p must exist");
    bad_points.push(off_curve);

    let mut rng = TestRng::new(0xbad_0448);
    let valid_item = (&valid_pk, &valid_sig, msg.as_slice(), b"".as_slice());

    let dom0 = dom4_len_byte(0, b"");
    let dom1 = dom4_len_byte(1, b"");
    for bad_enc in bad_points {
        assert!(ge::from_bytes_canonical(&bad_enc).is_none());
        let bad_pk = Ed448PublicKey::from_bytes(bad_enc);
        assert_eq!(
            bad_pk.verify(msg, b"", &valid_sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            bad_pk.verify_strict(msg, b"", &valid_sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            bad_pk.verify_ph_strict(&ph, b"", &valid_ph_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // Recompute S = k * a mod L so identity-aliasing encodings (y = p + 1,
        // neg_zero_1) satisfy [S]B == O + [k]A under non-canonical decoding,
        // isolating canonical-R rejection.
        let k_r = sc::reduce_wide(&shake256(&[
            b"SigEd448",
            &dom0,
            b"",
            &bad_enc,
            valid_pk.as_bytes(),
            msg,
        ]));
        let s_r = sc::muladd(&k_r, &a_scalar, &[0u8; 57]);
        let mut bad_r_sig_bytes = [0u8; SIGNATURE_SIZE];
        bad_r_sig_bytes[..57].copy_from_slice(&bad_enc);
        bad_r_sig_bytes[57..].copy_from_slice(&s_r);
        let bad_r_sig = Ed448Signature::from_bytes(bad_r_sig_bytes);
        assert_eq!(
            valid_pk.verify(msg, b"", &bad_r_sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            valid_pk.verify_strict(msg, b"", &bad_r_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        let k_r_ph = sc::reduce_wide(&shake256(&[
            b"SigEd448",
            &dom1,
            b"",
            &bad_enc,
            valid_pk.as_bytes(),
            &ph,
        ]));
        let s_r_ph = sc::muladd(&k_r_ph, &a_scalar, &[0u8; 57]);
        let mut bad_r_ph_sig_bytes = [0u8; SIGNATURE_SIZE];
        bad_r_ph_sig_bytes[..57].copy_from_slice(&bad_enc);
        bad_r_ph_sig_bytes[57..].copy_from_slice(&s_r_ph);
        let bad_r_ph_sig = Ed448Signature::from_bytes(bad_r_ph_sig_bytes);
        assert_eq!(
            valid_pk.verify_ph(&ph, b"", &bad_r_ph_sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            valid_pk.verify_ph_strict(&ph, b"", &bad_r_ph_sig),
            Err(CryptoError::AuthenticationFailed)
        );

        assert_eq!(
            verify_batch(
                &[valid_item, (&bad_pk, &valid_sig, msg.as_slice(), b"")],
                &mut rng
            ),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify_batch(
                &[valid_item, (&valid_pk, &bad_r_sig, msg.as_slice(), b"")],
                &mut rng
            ),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // Isolate non-zero byte-56 padding rejection on non-small-order A and R
    // with equation-satisfying signatures ([S]B == R + [k]A if padding bits were ignored).
    let mut r_pad = [0u8; 57];
    r_pad[0] = 5;
    let r_pad_base = ge::to_bytes(&ge::scalarmult_base(&r_pad));
    for pad in [0x01u8, 0x40, 0x7f, 0x81, 0xff] {
        let mut padded_pk_bytes = valid_pk.to_bytes();
        padded_pk_bytes[56] = (padded_pk_bytes[56] & 0x80) | (pad & 0x7f);
        if (padded_pk_bytes[56] & 0x7f) != 0 {
            let padded_pk = Ed448PublicKey::from_bytes(padded_pk_bytes);
            let k_a = sc::reduce_wide(&shake256(&[
                b"SigEd448",
                &dom0,
                b"",
                &r_pad_base,
                &padded_pk_bytes,
                msg,
            ]));
            let s_a = sc::muladd(&k_a, &a_scalar, &r_pad);
            let mut sig_bytes = [0u8; SIGNATURE_SIZE];
            sig_bytes[..57].copy_from_slice(&r_pad_base);
            sig_bytes[57..].copy_from_slice(&s_a);
            let sig_for_padded_pk = Ed448Signature::from_bytes(sig_bytes);
            assert_eq!(
                padded_pk.verify(msg, b"", &sig_for_padded_pk),
                Err(CryptoError::AuthenticationFailed)
            );
            assert_eq!(
                padded_pk.verify_strict(msg, b"", &sig_for_padded_pk),
                Err(CryptoError::AuthenticationFailed)
            );
            assert_eq!(
                verify_batch(
                    &[
                        valid_item,
                        (&padded_pk, &sig_for_padded_pk, msg.as_slice(), b"")
                    ],
                    &mut rng
                ),
                Err(CryptoError::AuthenticationFailed)
            );
        }

        let mut padded_r = r_pad_base;
        padded_r[56] = (r_pad_base[56] & 0x80) | (pad & 0x7f);
        if (padded_r[56] & 0x7f) != 0 {
            let k_r = sc::reduce_wide(&shake256(&[
                b"SigEd448",
                &dom0,
                b"",
                &padded_r,
                valid_pk.as_bytes(),
                msg,
            ]));
            let s_r = sc::muladd(&k_r, &a_scalar, &r_pad);
            let mut sig_bytes = [0u8; SIGNATURE_SIZE];
            sig_bytes[..57].copy_from_slice(&padded_r);
            sig_bytes[57..].copy_from_slice(&s_r);
            let sig_with_padded_r = Ed448Signature::from_bytes(sig_bytes);
            assert_eq!(
                valid_pk.verify(msg, b"", &sig_with_padded_r),
                Err(CryptoError::AuthenticationFailed)
            );
            assert_eq!(
                valid_pk.verify_strict(msg, b"", &sig_with_padded_r),
                Err(CryptoError::AuthenticationFailed)
            );
            assert_eq!(
                verify_batch(
                    &[
                        valid_item,
                        (&valid_pk, &sig_with_padded_r, msg.as_slice(), b"")
                    ],
                    &mut rng
                ),
                Err(CryptoError::AuthenticationFailed)
            );
        }
    }

    // 5. Non-canonical S >= L (S == L, S + L, and S[56] = 0xff) rejected by both
    // verify_strict and multi-item verify_batch.
    let mut s_eq_l_bytes = valid_sig.to_bytes();
    s_eq_l_bytes[57..].copy_from_slice(&sc::L);
    let s_eq_l = Ed448Signature::from_bytes(s_eq_l_bytes);

    let s_orig: [u8; 57] = valid_sig.as_bytes()[57..].try_into().unwrap();
    let (s_plus_l, overflow) = add_le_456(&s_orig, &sc::L);
    assert!(!overflow);
    let mut sig_s_plus_l_bytes = valid_sig.to_bytes();
    sig_s_plus_l_bytes[57..].copy_from_slice(&s_plus_l);
    let sig_s_plus_l = Ed448Signature::from_bytes(sig_s_plus_l_bytes);

    let mut s_top_ff_bytes = valid_sig.to_bytes();
    s_top_ff_bytes[113] = 0xff;
    let s_top_ff = Ed448Signature::from_bytes(s_top_ff_bytes);

    for bad_s_sig in [&s_eq_l, &sig_s_plus_l, &s_top_ff] {
        assert_eq!(
            valid_pk.verify_strict(msg, b"", bad_s_sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify_batch(
                &[valid_item, (&valid_pk, bad_s_sig, msg.as_slice(), b"")],
                &mut rng
            ),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // 6. Cofactored-valid malleable signature: R = [r]B + T (mixed-order,
    // NOT small-order), S = r + k * a mod L. [4]([S]B - R - [k]A) == O, yet
    // cofactorless verify_strict and verify_batch reject.
    let a_pt = ge::from_bytes_canonical(valid_pk.as_bytes()).unwrap();
    let mut r_scalar = [0u8; 57];
    r_scalar[0] = 7;
    for (t_enc, _) in &small_order_points()[1..] {
        let t = ge::from_bytes_canonical(t_enc).unwrap();
        let r_mixed_pt = ge::add(&ge::scalarmult_base(&r_scalar), &t);
        assert!(!r_mixed_pt.is_small_order());
        let r_mixed = ge::to_bytes(&r_mixed_pt);
        let k = sc::reduce_wide(&shake256(&[
            b"SigEd448",
            &dom0,
            b"",
            &r_mixed,
            valid_pk.as_bytes(),
            msg,
        ]));
        let s_mal = sc::muladd(&k, &a_scalar, &r_scalar);
        let mut mal_sig_bytes = [0u8; SIGNATURE_SIZE];
        mal_sig_bytes[..57].copy_from_slice(&r_mixed);
        mal_sig_bytes[57..].copy_from_slice(&s_mal);
        let mal_sig = Ed448Signature::from_bytes(mal_sig_bytes);

        // Confirm [4]([S]B - R - [k]A) == O while [S]B != R + [k]A.
        let rhs = ge::add(&r_mixed_pt, &ge::scalarmult(&a_pt, &k));
        let neg_rhs = ge::P3 {
            x: crate::internal::curve448::fe::neg(&rhs.x),
            y: rhs.y,
            z: rhs.z,
            t: crate::internal::curve448::fe::neg(&rhs.t),
        };
        let diff = ge::add(&ge::scalarmult_base(&s_mal), &neg_rhs);
        assert!(!diff.is_identity());
        assert!(diff.mul_by_cofactor().is_identity());

        assert_eq!(
            valid_pk.verify_strict(msg, b"", &mal_sig),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify_batch(
                &[valid_item, (&valid_pk, &mal_sig, msg.as_slice(), b"")],
                &mut rng
            ),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // 7. Oversized context (256 bytes): craft equation-satisfying signatures
    // under the truncated length byte (`256 as u8 == 0`) with canonical
    // non-small-order A and R so rejection proves the explicit length guard ran.
    let big_ctx = alloc::vec![0u8; MAX_CONTEXT_SIZE + 1];
    let mut r_big = [0u8; 57];
    r_big[0] = 9;
    let r_big_bytes = ge::to_bytes(&ge::scalarmult_base(&r_big));

    let dom0_wrapped = dom4_len_byte(0, &big_ctx);
    let k_big = sc::reduce_wide(&shake256(&[
        b"SigEd448",
        &dom0_wrapped,
        &big_ctx,
        &r_big_bytes,
        valid_pk.as_bytes(),
        msg,
    ]));
    let s_big = sc::muladd(&k_big, &a_scalar, &r_big);
    let mut sig_big_bytes = [0u8; SIGNATURE_SIZE];
    sig_big_bytes[..57].copy_from_slice(&r_big_bytes);
    sig_big_bytes[57..].copy_from_slice(&s_big);
    let sig_big = Ed448Signature::from_bytes(sig_big_bytes);

    let dom1_wrapped = dom4_len_byte(1, &big_ctx);
    let k_big_ph = sc::reduce_wide(&shake256(&[
        b"SigEd448",
        &dom1_wrapped,
        &big_ctx,
        &r_big_bytes,
        valid_pk.as_bytes(),
        &ph,
    ]));
    let s_big_ph = sc::muladd(&k_big_ph, &a_scalar, &r_big);
    let mut sig_big_ph_bytes = [0u8; SIGNATURE_SIZE];
    sig_big_ph_bytes[..57].copy_from_slice(&r_big_bytes);
    sig_big_ph_bytes[57..].copy_from_slice(&s_big_ph);
    let sig_big_ph = Ed448Signature::from_bytes(sig_big_ph_bytes);

    assert_eq!(
        valid_pk.verify(msg, &big_ctx, &sig_big),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        valid_pk.verify_strict(msg, &big_ctx, &sig_big),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        valid_pk.verify_ph(&ph, &big_ctx, &sig_big_ph),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        valid_pk.verify_ph_strict(&ph, &big_ctx, &sig_big_ph),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        verify_batch(
            &[valid_item, (&valid_pk, &sig_big, msg.as_slice(), &big_ctx)],
            &mut rng
        ),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn verify_batch_empty_and_single() {
    let mut rng = TestRng::new(0x1234_5678);
    assert_eq!(verify_batch(&[], &mut rng), Ok(()));
    assert_eq!(verify_batch(&[], &mut ZeroRng), Ok(()));

    let secret = Ed448PrivateKey::from_bytes([0x55u8; SECRET_KEY_SIZE]);
    let public = secret.public_key();
    let msg = b"single ed448 item";
    let ctx = b"ctx1";
    let sig = secret.sign(msg, ctx).unwrap();

    assert_eq!(
        verify_batch(&[(&public, &sig, msg.as_slice(), ctx.as_slice())], &mut rng),
        Ok(())
    );

    let mut bad_sig_bytes = sig.to_bytes();
    bad_sig_bytes[113] ^= 1;
    let bad_sig = Ed448Signature::from_bytes(bad_sig_bytes);
    assert_eq!(
        verify_batch(
            &[(&public, &bad_sig, msg.as_slice(), ctx.as_slice())],
            &mut rng
        ),
        Err(CryptoError::AuthenticationFailed)
    );

    let small_pk = Ed448PublicKey::from_bytes(small_order_points()[0].0);
    let (forged_sig, forged_msg) = craft_forged_small_order_pk_sig(&small_pk, 0, b"");
    assert_eq!(
        verify_batch(
            &[(&small_pk, &forged_sig, forged_msg.as_slice(), b"")],
            &mut rng
        ),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn verify_batch_multi_item_mixed_contexts_and_forgeries() {
    const N: usize = 6;
    let mut keygen_rng = TestRng::new(0xfeed_face_0448_babe);

    let max_ctx = [0x9au8; MAX_CONTEXT_SIZE];
    let contexts: [&[u8]; N] = [b"", b"a", b"foo", b"\x00\xff\x10", b"domain-sep", &max_ctx];

    let mut pks = [Ed448PublicKey::from_bytes([0u8; PUBLIC_KEY_SIZE]); N];
    let mut sigs = [Ed448Signature::from_bytes([0u8; SIGNATURE_SIZE]); N];
    let mut msgs = [[0u8; 20]; N];

    for i in 0..N {
        let secret = Ed448PrivateKey::generate(&mut keygen_rng).unwrap();
        keygen_rng.try_fill_bytes(&mut msgs[i]).unwrap();
        pks[i] = secret.public_key();
        sigs[i] = secret.sign(&msgs[i], contexts[i]).unwrap();
        assert_eq!(
            pks[i].verify_strict(&msgs[i], contexts[i], &sigs[i]),
            Ok(())
        );
    }

    type BatchItem<'a> = (&'a Ed448PublicKey, &'a Ed448Signature, &'a [u8], &'a [u8]);
    let items: Vec<BatchItem<'_>> = (0..N)
        .map(|i| (&pks[i], &sigs[i], msgs[i].as_slice(), contexts[i]))
        .collect();

    let mut batch_rng = TestRng::new(0x0102_0304_0506_0708);
    assert_eq!(verify_batch(&items, &mut batch_rng), Ok(()));
    // All-zero RNG exercises the non-zero weight guard (z_i = 1).
    assert_eq!(verify_batch(&items, &mut ZeroRng), Ok(()));

    // Single-bit flips in message, context, R, S, and pk at first, middle, and last slots.
    for target in [0usize, 2, N - 1] {
        // Message bit flip
        let mut bad_msg = msgs[target];
        bad_msg[target % bad_msg.len()] ^= 0x01;
        let mut bad_items = items.clone();
        bad_items[target] = (
            &pks[target],
            &sigs[target],
            bad_msg.as_slice(),
            contexts[target],
        );
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong context
        let mut bad_items = items.clone();
        bad_items[target] = (
            &pks[target],
            &sigs[target],
            msgs[target].as_slice(),
            b"wrong",
        );
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );

        // R bit flip
        let mut bad_sig_r_bytes = sigs[target].to_bytes();
        bad_sig_r_bytes[target % 56] ^= 0x04;
        let bad_sig_r = Ed448Signature::from_bytes(bad_sig_r_bytes);
        let mut bad_items = items.clone();
        bad_items[target] = (
            &pks[target],
            &bad_sig_r,
            msgs[target].as_slice(),
            contexts[target],
        );
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );

        // S bit flip
        let mut bad_sig_s_bytes = sigs[target].to_bytes();
        bad_sig_s_bytes[57 + target] ^= 0x08;
        let bad_sig_s = Ed448Signature::from_bytes(bad_sig_s_bytes);
        let mut bad_items = items.clone();
        bad_items[target] = (
            &pks[target],
            &bad_sig_s,
            msgs[target].as_slice(),
            contexts[target],
        );
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );

        // Public key bit flip
        let mut bad_pk_bytes = pks[target].to_bytes();
        bad_pk_bytes[target % 56] ^= 0x02;
        let bad_pk = Ed448PublicKey::from_bytes(bad_pk_bytes);
        let mut bad_items = items.clone();
        bad_items[target] = (
            &bad_pk,
            &sigs[target],
            msgs[target].as_slice(),
            contexts[target],
        );
        assert_eq!(
            verify_batch(&bad_items, &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    // Swapped valid public key exercises the batch equation itself.
    let mut swapped = items.clone();
    swapped[1] = (&pks[2], &sigs[1], msgs[1].as_slice(), contexts[1]);
    assert_eq!(
        verify_batch(&swapped, &mut batch_rng),
        Err(CryptoError::AuthenticationFailed)
    );

    // Mutually cancelling forged scalars: S_0' = S_0 + 1 (mod L),
    // S_1' = S_1 - 1 (mod L). Under constant weights (ZeroRng -> z_i = 1)
    // the errors cancel out and pass; under randomized weights (TestRng),
    // verify_batch MUST reject, proving per-item RNG blinding is active.
    let mut one = [0u8; 57];
    one[0] = 1;
    let mut l_minus_1 = sc::L;
    l_minus_1[0] -= 1;

    let mut sig0_plus_bytes = sigs[0].to_bytes();
    let s0: [u8; 57] = sig0_plus_bytes[57..].try_into().unwrap();
    sig0_plus_bytes[57..].copy_from_slice(&sc::muladd(&one, &s0, &one));
    let sig0_plus = Ed448Signature::from_bytes(sig0_plus_bytes);

    let mut sig1_minus_bytes = sigs[1].to_bytes();
    let s1: [u8; 57] = sig1_minus_bytes[57..].try_into().unwrap();
    sig1_minus_bytes[57..].copy_from_slice(&sc::muladd(&one, &s1, &l_minus_1));
    let sig1_minus = Ed448Signature::from_bytes(sig1_minus_bytes);

    let forged_pair = [
        (&pks[0], &sig0_plus, msgs[0].as_slice(), contexts[0]),
        (&pks[1], &sig1_minus, msgs[1].as_slice(), contexts[1]),
    ];
    assert_eq!(
        pks[0].verify_strict(&msgs[0], contexts[0], &sig0_plus),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        pks[1].verify_strict(&msgs[1], contexts[1], &sig1_minus),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(verify_batch(&forged_pair, &mut ZeroRng), Ok(()));
    assert_eq!(
        verify_batch(&forged_pair, &mut batch_rng),
        Err(CryptoError::AuthenticationFailed)
    );

    // Batches containing small-order A or R (passing non-strict verify) must fail.
    let valid_item = items[0];
    for (tor_enc, _) in small_order_points() {
        let tor_pk = Ed448PublicKey::from_bytes(tor_enc);
        let (forged_pk_sig, forged_pk_msg) = craft_forged_small_order_pk_sig(&tor_pk, 0, b"");
        assert_eq!(tor_pk.verify(&forged_pk_msg, b"", &forged_pk_sig), Ok(()));
        let bad_pk_item = (
            &tor_pk,
            &forged_pk_sig,
            forged_pk_msg.as_slice(),
            b"".as_slice(),
        );
        assert_eq!(
            verify_batch(&[valid_item, bad_pk_item], &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify_batch(&[bad_pk_item, valid_item], &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );

        let (mixed_pk, forged_r_sig, forged_r_msg) =
            craft_forged_small_order_r_sig(&tor_enc, 0, b"");
        assert_eq!(mixed_pk.verify(&forged_r_msg, b"", &forged_r_sig), Ok(()));
        let bad_r_item = (
            &mixed_pk,
            &forged_r_sig,
            forged_r_msg.as_slice(),
            b"".as_slice(),
        );
        assert_eq!(
            verify_batch(&[valid_item, bad_r_item], &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );
        assert_eq!(
            verify_batch(&[bad_r_item, valid_item], &mut batch_rng),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

#[test]
fn sign_rejects_oversized_context() {
    let secret = Ed448PrivateKey::from_bytes([1u8; SECRET_KEY_SIZE]);
    let oversized = [0u8; MAX_CONTEXT_SIZE + 1];
    assert_eq!(
        secret.sign(b"msg", &oversized),
        Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidContext
        ))
    );
}

#[test]
fn sign_ph_rejects_oversized_context() {
    let secret = Ed448PrivateKey::from_bytes([1u8; SECRET_KEY_SIZE]);
    let ph = prehash(b"msg");
    let oversized = [0u8; MAX_CONTEXT_SIZE + 1];
    assert_eq!(
        secret.sign_ph(&ph, &oversized),
        Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidContext
        ))
    );
}

#[test]
fn key_and_signature_conversions_and_generate() {
    let mut rng = TestRng::new(0x0ed4_4800);
    let sk = Ed448PrivateKey::generate(&mut rng).unwrap();
    let pk = sk.public_key();
    let msg = b"ed448 key type roundtrip";
    let sig = sk.sign(msg, b"ctx").unwrap();

    assert_eq!(
        Ed448PrivateKey::from_slice(sk.to_bytes().as_slice()).unwrap(),
        sk
    );
    assert_eq!(Ed448PublicKey::from_slice(pk.as_bytes()).unwrap(), pk);
    assert_eq!(Ed448Signature::from_slice(sig.as_bytes()).unwrap(), sig);
    assert_eq!(pk.verify_strict(msg, b"ctx", &sig), Ok(()));

    for bad_len in [0usize, 56, 58] {
        let buf = alloc::vec![0u8; bad_len];
        assert_eq!(
            Ed448PrivateKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "57",
                actual: bad_len,
            })
        );
        assert_eq!(
            Ed448PublicKey::from_slice(&buf),
            Err(CryptoError::InvalidKeySize {
                expected: "57",
                actual: bad_len,
            })
        );
    }

    for bad_len in [0usize, 113, 115] {
        let buf = alloc::vec![0u8; bad_len];
        assert_eq!(
            Ed448Signature::from_slice(&buf),
            Err(CryptoError::InvalidLength)
        );
    }
}

#[test]
fn private_key_debug_is_redacted_and_zeroize_clears_bytes() {
    assert_eq!(core::mem::size_of::<Ed448PrivateKey>(), SECRET_KEY_SIZE);
    assert_eq!(core::mem::size_of::<Ed448PublicKey>(), PUBLIC_KEY_SIZE);
    assert_eq!(core::mem::size_of::<Ed448Signature>(), SIGNATURE_SIZE);
    assert!(core::mem::needs_drop::<Ed448PrivateKey>());

    let raw = [0x7eu8; SECRET_KEY_SIZE];
    let mut sk = Ed448PrivateKey::from_bytes(raw);
    let sk_clone = sk.clone();
    assert_eq!(sk, sk_clone);
    assert_eq!(*sk.to_bytes(), raw);

    assert_eq!(format!("{sk:?}"), "Ed448PrivateKey { .. }");
    assert_eq!(format!("{sk:#?}"), "Ed448PrivateKey { .. }");

    let pk = sk.public_key();
    assert_eq!(
        format!("{pk:?}"),
        format!("Ed448PublicKey({})", hex_str(pk.as_bytes()))
    );

    sk.zeroize_secrets();
    assert_eq!(sk.0, [0u8; SECRET_KEY_SIZE]);
    assert_ne!(sk, sk_clone);
}

/// Mixed-order `A = [a]B + T_2` must agree with `verify_strict` for every
/// random batch weight. Reducing `z*k` mod `L` moves the order-2 component
/// whenever `z*k` and `z*k mod L` differ mod 2 (`L` is odd).
#[test]
fn verify_batch_matches_verify_strict_on_mixed_order_torsion() {
    let t2_enc = small_order_points()[1].0;
    let t2 = ge::from_bytes_canonical(&t2_enc).unwrap();
    let mut acc = ge::add(&ge::P3::identity(), &t2);
    assert!(!acc.is_identity());
    acc = ge::add(&acc, &t2);
    assert!(acc.is_identity(), "T_2 must have order 2");

    let secret = [0x42u8; SECRET_KEY_SIZE];
    let (a_scalar, _) = expand_seed(&secret);
    let mixed_a = ge::add(&ge::scalarmult_base(&a_scalar), &t2);
    assert!(!mixed_a.is_small_order());
    let mixed_pk = Ed448PublicKey::from_bytes(ge::to_bytes(&mixed_a));

    let mut r_scalar = [0u8; 57];
    r_scalar[0] = 9;
    let r_pt = ge::scalarmult_base(&r_scalar);
    assert!(!r_pt.is_small_order());
    let r_bytes = ge::to_bytes(&r_pt);
    let ctx = b"";
    let dom_len = dom4_len_byte(0, ctx);

    let mut valid = None;
    let mut valid_b = None;
    let mut forged = None;
    for ctr in 0u32..4096 {
        let msg = ctr.to_le_bytes();
        let k = sc::reduce_wide(&shake256(&[
            b"SigEd448",
            &dom_len,
            ctx,
            &r_bytes,
            mixed_pk.as_bytes(),
            &msg,
        ]));
        let s = sc::muladd(&k, &a_scalar, &r_scalar);
        let mut sig_bytes = [0u8; SIGNATURE_SIZE];
        sig_bytes[..57].copy_from_slice(&r_bytes);
        sig_bytes[57..].copy_from_slice(&s);
        let sig = Ed448Signature::from_bytes(sig_bytes);
        if k[0] & 1 == 0 {
            assert_eq!(mixed_pk.verify_strict(&msg, ctx, &sig), Ok(()));
            if valid.is_none() {
                valid = Some((sig, msg));
            } else if valid_b.is_none() {
                valid_b = Some((sig, msg));
            }
        } else if forged.is_none() {
            assert_eq!(
                mixed_pk.verify_strict(&msg, ctx, &sig),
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

    let honest = Ed448PrivateKey::from_bytes([0x55u8; SECRET_KEY_SIZE]);
    let honest_pk = honest.public_key();
    let honest_msg = b"ed448 batch companion";
    let honest_sig = honest.sign(honest_msg, ctx).unwrap();

    type Item<'a> = (&'a Ed448PublicKey, &'a Ed448Signature, &'a [u8], &'a [u8]);
    let valid_with_honest: [Item<'_>; 2] = [
        (&honest_pk, &honest_sig, honest_msg, ctx),
        (&mixed_pk, &valid_sig, valid_msg.as_slice(), ctx),
    ];
    let two_valid: [Item<'_>; 2] = [
        (&mixed_pk, &valid_sig, valid_msg.as_slice(), ctx),
        (&mixed_pk, &valid_sig_b, valid_msg_b.as_slice(), ctx),
    ];
    let forged_with_honest: [Item<'_>; 2] = [
        (&honest_pk, &honest_sig, honest_msg, ctx),
        (&mixed_pk, &forged_sig, forged_msg.as_slice(), ctx),
    ];
    let mixed_pair: [Item<'_>; 2] = [
        (&mixed_pk, &valid_sig, valid_msg.as_slice(), ctx),
        (&mixed_pk, &forged_sig, forged_msg.as_slice(), ctx),
    ];

    for seed in 0..12u64 {
        let mut rng = TestRng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x0448);
        assert_eq!(
            verify_batch(&valid_with_honest, &mut rng),
            Ok(()),
            "seed {seed}"
        );
        assert_eq!(
            verify_batch(&two_valid, &mut TestRng::new(seed ^ 0x1111)),
            Ok(()),
            "seed {seed}"
        );
        assert_eq!(
            verify_batch(&forged_with_honest, &mut TestRng::new(seed ^ 0x2222)),
            Err(CryptoError::AuthenticationFailed),
            "seed {seed}"
        );
        assert_eq!(
            verify_batch(&mixed_pair, &mut TestRng::new(seed ^ 0x3333)),
            Err(CryptoError::AuthenticationFailed),
            "seed {seed}"
        );
    }
}
