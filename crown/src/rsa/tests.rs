//! RSA test vectors generated with the system OpenSSL 3.5.8 CLI
//! (`openssl genrsa 1024`, `openssl dgst -sign`, `openssl pkeyutl`).

use super::der;
use super::*;
use crate::envelope::EvpHash;
use crate::kdf::HashFactory;
use alloc::vec::Vec;

/// Deterministic splitmix64-based RNG for reproducible padding and keys.
struct TestRng(u64);

impl TestRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
}

impl Rng for TestRng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

const PRIV_DER: &str = concat!(
    "30820277020100300d06092a864886f70d0101010500048202613082025d0201",
    "00028181009d7210d4fb192602aaf2466f7e89be08fc9336a7ab64c17727180d",
    "5760732b16ebe13e2339cdea1fc03b77fbf3428a19413a63ab1f58658e9f3a83",
    "88d660a86e837d838713fef586ef57f77336b0f5c140848edaaa3373550f2002",
    "7733832c44bcfe98d6196ccb9d238f860fb12ed0e658ebfc25812040fb92584c",
    "678165057702030100010281804dcb54a1c7c82f4dd6258bc3ff6413efe0cce4",
    "8e88536a7c7366a100f179366b46f5ae7c3d4d8f474cf6955c7a600058663071",
    "9ad60c1972151f166b007216066e80da66a6e812a27a0b25ec65d1f2892ecbb6",
    "e4184c2070675ee1c7bae59ed2f40846e3cefbc0f9e3042f574171e8ccee1ce7",
    "a6a47d686d88e4304de2a42a71024100d199cae106c4795434ea176d505b4b64",
    "6fa7ce19f36751cc5d5c734fc28b2d91a264fd9119487aa52b782a1f6288a11b",
    "65d74bdd09c94f3831058e15beb7467b024100c04c9b22087ec3032dae2e01fb",
    "0761930dc29a85cec803a58106013a383e3b0ffcfddbbf451d2f8be6354979bf",
    "8c514a4940e20762cce7a7011d2a5b69e5ea35024027540d1e460fcd98404980",
    "55d1931fc55bb207d914b3d944586c4572bcd5329ab5f6ef212fb64ad4fd2011",
    "ff4b94c96e03a0ef2a2d70e97d68ad5b28b75d5a4b0241008882d96e2391b966",
    "bc3af63639ba57ae490a691fac57991f18a4e6a229e323928a0abcc0df938479",
    "50076c0d9dc942bbf59cb5d8806eedd4449a2bc3913dc231024100b4608a268c",
    "cf8c6a8bea7bb0833f908085b51df7926a1edb0dcd6652e7115e3732ca9bfd43",
    "5eabbfbd49cd35f95bf11a9d5ddfabfb494c78ac7792fba398d015"
);

const PUB_DER: &str = concat!(
    "308189028181009d7210d4fb192602aaf2466f7e89be08fc9336a7ab64c17727",
    "180d5760732b16ebe13e2339cdea1fc03b77fbf3428a19413a63ab1f58658e9f",
    "3a8388d660a86e837d838713fef586ef57f77336b0f5c140848edaaa3373550f",
    "20027733832c44bcfe98d6196ccb9d238f860fb12ed0e658ebfc25812040fb92",
    "584c67816505770203010001"
);

const MSG: &str = concat!(
    "63726f776e207273612074657374206d65737361676520666f72207061646469",
    "6e6720636865636b730a"
);

const SIG256: &str = concat!(
    "584b4320de920eaad7bcdeafc7650cf929a1c495a1e1d32e9e94b04503e077d3",
    "e7b7c54cf2cd43b25b2688fd08c35ce0493c7466e2d30a38b40bdcbaac553446",
    "fa1ad1da65111f57e39e98254102faf127435b6019a3176f9b040b1c6fedfe1a",
    "8be5e7b532eb576d3dbca6decc1c78b51ff55d6a0e0288116ae1123a173626af"
);

const SIGPSS: &str = concat!(
    "65db6887e7ac94d5e9227de535cc8283dc0d090ea8a66374a166e93294ff1180",
    "5049d7f4e926b8b84bc519dd0b54b5e9558231e050629681b62d415a37173cb8",
    "bd907ac26d0f14b6114b933cc84af77ff5486d2f3add7b3cc1dcc9ad2f69fd7e",
    "6e055a110951411c1b06b05aa2930a1c000b61881ddea57939aaea6558bf4659"
);

const CT_PKCS1: &str = concat!(
    "8d4280ba1cc8a6d76573e18c0b2c2a9e65b23cddfe21e8a3c6f4ff1c459219f6",
    "62cd3071711c47e41da13d59209dd98e51b998ec03cf7e447c35d6fe676c94fb",
    "96002a9778aad11ab3b67621c0a5254c64f05add5476d3370db6deefc0ff421d",
    "7b602e07a5ae1d2bee897dee2210d2bd650bcec0bdf0710e4e10255c2b1696c1"
);

const CT_OAEP: &str = concat!(
    "14deef4c8b80d986beead65e548f46c9dc02a6c20c90ec711ad919f75a1fd18a",
    "57240b0b29c2c454036c771e72bd22ac73af5f46a053ebe7c25a6e670c4968e5",
    "69abb590df227f3e56d93215b239bda2aed9d0986011db360daa7b2bee912782",
    "524119d0d98eaf68383d8183ca4e4b9ef8f7b55a70731071f4df385e5eb68754"
);

fn sha256() -> HashFactory {
    EvpHash::new_sha256
}

fn private_key() -> RsaPrivateKey {
    let (n, e, d, p, q, dp, dq, qinv) =
        der::parse_pkcs8_rsa_private_key(&hex_bytes(PRIV_DER)).unwrap();
    RsaPrivateKey::from_components(
        &n,
        &e,
        &d,
        Some(&p),
        Some(&q),
        Some(&dp),
        Some(&dq),
        Some(&qinv),
    )
    .unwrap()
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn pkcs1v15_signature_interop() {
    let key = private_key();
    let msg = hex_bytes(MSG);
    let sig = hex_bytes(SIG256);

    // Sign and compare byte-for-byte with the OpenSSL-produced signature
    // (PKCS#1 v1.5 signatures are deterministic).
    let mine = key.sign_pkcs1v15(sha256(), &msg).unwrap();
    assert_eq!(mine, sig);

    // Verify the OpenSSL signature.
    assert!(key.public().verify_pkcs1v15(sha256(), &msg, &sig).unwrap());

    // Tampering fails.
    let mut bad = sig.clone();
    bad[10] ^= 1;
    assert!(!key.public().verify_pkcs1v15(sha256(), &msg, &bad).unwrap());
    assert!(!key
        .public()
        .verify_pkcs1v15(crate::envelope::EvpHash::new_sha512, &msg, &sig)
        .unwrap());
}

#[test]
fn pss_verify_interop() {
    let key = private_key();
    let msg = hex_bytes(MSG);
    let sig = hex_bytes(SIGPSS);

    // OpenSSL signed with salt length 32.
    assert!(key.public().verify_pss(sha256(), &msg, &sig, 32).unwrap());
    // Wrong salt length fails.
    assert!(!key.public().verify_pss(sha256(), &msg, &sig, 20).unwrap());
}

#[test]
fn pss_sign_roundtrip() {
    let mut rng = TestRng(0x5eed_1234_5678_9abc);
    let key = private_key();
    let msg = hex_bytes(MSG);

    let sig = key.sign_pss(sha256(), &msg, 32, &mut rng).unwrap();
    assert!(key.public().verify_pss(sha256(), &msg, &sig, 32).unwrap());
    assert!(!key.public().verify_pss(sha256(), &msg, &sig, 31).unwrap());

    // Signatures from the same salt length but different randomness differ.
    let sig2 = key.sign_pss(sha256(), &msg, 32, &mut rng).unwrap();
    assert_ne!(sig, sig2);
}

#[test]
fn pkcs1v15_encryption_interop() {
    let key = private_key();
    let msg = hex_bytes(MSG);
    let ct = hex_bytes(CT_PKCS1);

    // Decrypt the OpenSSL-encrypted message.
    assert_eq!(key.decrypt_pkcs1v15(&ct).unwrap(), msg);

    // Round-trip through our own encryption.
    let mut rng = TestRng(42);
    let mine = key.public().encrypt_pkcs1v15(&mut rng, &msg).unwrap();
    assert_eq!(key.decrypt_pkcs1v15(&mine).unwrap(), msg);
    assert_ne!(mine, ct);
}

#[test]
fn oaep_interop() {
    let key = private_key();
    let msg = hex_bytes(MSG);
    let ct = hex_bytes(CT_OAEP);

    assert_eq!(key.decrypt_oaep(sha256(), &ct).unwrap(), msg);

    let mut rng = TestRng(7);
    let mine = key.public().encrypt_oaep(sha256(), &mut rng, &msg).unwrap();
    assert_eq!(key.decrypt_oaep(sha256(), &mine).unwrap(), msg);

    // Wrong digest fails the OAEP decode.
    assert!(key
        .decrypt_oaep(crate::envelope::EvpHash::new_sha512, &ct)
        .is_err());
}

#[test]
fn raw_out_of_range() {
    let key = private_key();
    let long = alloc::vec![0xffu8; key.public().size()];
    assert!(key.public().encrypt_raw(&long).is_err());
    assert!(key.decrypt_raw(&long).is_err());
}

#[test]
fn keygen_roundtrip() {
    let mut rng = TestRng(0xdead_beef_cafe_f00d);
    let key = RsaPrivateKey::generate(512, 65537, &mut rng).unwrap();

    // Components are consistent: e * d == 1 (mod (p-1)(q-1)).
    let p = key.p.as_ref().unwrap();
    let q = key.q.as_ref().unwrap();
    let e = Bn::from_be_bytes(&key.public.e());
    let n = Bn::from_be_bytes(&key.public.n());
    assert_eq!(p.mul(q), n);

    let phi = p.sub(&Bn::one()).unwrap().mul(&q.sub(&Bn::one()).unwrap());
    let d = Bn::from_be_bytes({
        // d is private to the module; recompute it from CRT for the check.
        let _ = &key.d;
        &key.d.to_be_bytes()
    });
    assert_eq!(e.mul(&d).modulus(&phi), Bn::one());

    // The factors are probable primes.
    assert!(prime::is_probable_prime(p, 8, &mut rng).unwrap());
    assert!(prime::is_probable_prime(q, 8, &mut rng).unwrap());

    // Sign/verify and encrypt/decrypt round-trips.
    let msg = b"keygen roundtrip";
    let sig = key.sign_pkcs1v15(sha256(), msg).unwrap();
    assert!(key.public().verify_pkcs1v15(sha256(), msg, &sig).unwrap());

    let mut rng2 = TestRng(3);
    let ct = key
        .public()
        .encrypt_oaep(crate::envelope::EvpHash::new_sha1, &mut rng2, msg)
        .unwrap();
    assert_eq!(
        key.decrypt_oaep(crate::envelope::EvpHash::new_sha1, &ct)
            .unwrap(),
        msg
    );
}

#[test]
fn der_roundtrip() {
    let (n, e, d, p, q, dp, dq, qinv) =
        der::parse_pkcs8_rsa_private_key(&hex_bytes(PRIV_DER)).unwrap();

    // The public key re-encodes byte-for-byte to OpenSSL's PKCS#1 DER.
    let re_pub = der::rsa_public_key_der(&n, &e);
    assert_eq!(re_pub, hex_bytes(PUB_DER));

    // The private key round-trips through our own encoder/parser.
    let re = der::rsa_private_key_der(&n, &e, &d, &p, &q, &dp, &dq, &qinv);
    let again = der::parse_rsa_private_key(&re).unwrap();
    assert_eq!(again, (n, e, d, p, q, dp, dq, qinv));
}

#[test]
fn private_key_debug_redacted() {
    let key = private_key();
    let dbg = alloc::format!("{key:?}");

    assert!(dbg.contains("RsaPrivateKey"));
    assert!(dbg.contains("public"));
    assert!(dbg.contains(".."));

    // Secret field names must not be printed.
    for forbidden in [" d:", " p:", " q:", " dp:", " dq:", " qinv:"] {
        assert!(
            !dbg.contains(forbidden),
            "Debug output leaked field name {forbidden}: {dbg}"
        );
    }

    // None of the secret limb values may appear in the formatted output.
    let secret_bns = [
        Some(&key.d),
        key.p.as_ref(),
        key.q.as_ref(),
        key.dp.as_ref(),
        key.dq.as_ref(),
        key.qinv.as_ref(),
    ];
    for bn in secret_bns.into_iter().flatten() {
        for &limb in &bn.limbs {
            let dec = alloc::format!("{limb}");
            let hex_lo = alloc::format!("{limb:x}");
            assert!(
                !dbg.contains(&dec),
                "Debug output leaked decimal limb {dec}"
            );
            assert!(
                !dbg.contains(&hex_lo),
                "Debug output leaked hex limb {hex_lo}"
            );
        }
    }
}

#[test]
fn eme_pkcs1_decode_valid_and_invalid() {
    // Valid: minimum length (11 bytes) with empty message.
    let mut min_em = alloc::vec![0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 0x00];
    assert_eq!(eme_pkcs1_decode(&min_em).unwrap(), alloc::vec![]);

    // Valid: max-length message for a 128-byte block (117 bytes).
    let max_msg: Vec<u8> = (0u8..117).collect();
    let mut max_em = alloc::vec![0x00, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x00];
    max_em.extend_from_slice(&max_msg);
    assert_eq!(max_em.len(), 128);
    assert_eq!(eme_pkcs1_decode(&max_em).unwrap(), max_msg);

    // Valid: message containing leading, interior, and trailing 0x00 bytes.
    let msg_with_zeros = [0x00, 0x00, 0x42, 0x00, 0x99, 0x00];
    let mut em_zeros = alloc::vec![0x00, 0x02];
    em_zeros.extend_from_slice(&[0x55; 12]);
    em_zeros.push(0x00);
    em_zeros.extend_from_slice(&msg_with_zeros);
    assert_eq!(eme_pkcs1_decode(&em_zeros).unwrap(), msg_with_zeros);

    let expected_err = Err(CryptoError::StrError("rsa: decryption error"));

    // Invalid: too short (< 11).
    assert_eq!(eme_pkcs1_decode(&[]), expected_err);
    assert_eq!(eme_pkcs1_decode(&min_em[..10]), expected_err);

    // Invalid: wrong em[0].
    for bad0 in [0x01u8, 0x02, 0xff] {
        let mut bad = min_em.clone();
        bad[0] = bad0;
        assert_eq!(
            eme_pkcs1_decode(&bad),
            expected_err,
            "accepted bad em[0]={bad0:#x}"
        );
    }

    // Invalid: wrong em[1].
    for bad1 in [0x00u8, 0x01, 0x03, 0xff] {
        let mut bad = min_em.clone();
        bad[1] = bad1;
        assert_eq!(
            eme_pkcs1_decode(&bad),
            expected_err,
            "accepted bad em[1]={bad1:#x}"
        );
    }

    // Invalid: 0x00 inside PS at every index 2..=9 (fewer than 8 non-zero PS bytes).
    for zero_pos in 2..=9 {
        let mut bad = alloc::vec![0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x00, 0x41, 0x42];
        bad[zero_pos] = 0x00;
        assert_eq!(
            eme_pkcs1_decode(&bad),
            expected_err,
            "accepted 0x00 in PS at index {zero_pos}"
        );
    }

    // Invalid: no 0x00 separator anywhere after index 1.
    min_em[10] = 0x09;
    assert_eq!(eme_pkcs1_decode(&min_em), expected_err);
    let no_sep = [0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    assert_eq!(eme_pkcs1_decode(&no_sep), expected_err);
}

#[test]
fn eme_oaep_decode_valid_and_invalid() {
    let hash = sha256();
    let h_len = 32usize;
    let k = 128usize;
    let mut rng = TestRng(0x0ae9_1234_5678);

    // Helper to mask raw (em0, seed, db) into an OAEP EM block for testing
    // malformed padding after unmasking.
    let mask_oaep = |em0: u8, raw_seed: &[u8], raw_db: &[u8]| -> Vec<u8> {
        let mut em = alloc::vec![0u8; 1 + raw_seed.len() + raw_db.len()];
        em[0] = em0;
        let (seed, db) = em[1..].split_at_mut(raw_seed.len());
        seed.copy_from_slice(raw_seed);
        db.copy_from_slice(raw_db);
        let db_mask = mgf1(hash, seed, db.len()).unwrap();
        for (b, m) in db.iter_mut().zip(db_mask.iter()) {
            *b ^= m;
        }
        let seed_mask = mgf1(hash, db, seed.len()).unwrap();
        for (b, m) in seed.iter_mut().zip(seed_mask.iter()) {
            *b ^= m;
        }
        em
    };

    // Valid: empty message at exact minimum block size (2*h_len + 2).
    let min_k = 2 * h_len + 2;
    let em_empty_min = eme_oaep_encode(hash, &mut rng, &[], min_k, &[]).unwrap();
    assert_eq!(eme_oaep_decode(hash, &em_empty_min, &[]).unwrap(), &[]);

    // Valid: max-length message for k = 128 (62 bytes).
    let max_msg: Vec<u8> = (0u8..(k - 2 * h_len - 2) as u8).collect();
    let em_max = eme_oaep_encode(hash, &mut rng, &max_msg, k, &[]).unwrap();
    assert_eq!(eme_oaep_decode(hash, &em_max, &[]).unwrap(), max_msg);

    // Valid: message containing 0x00 and 0x01 bytes, plus non-empty label.
    let tricky_msg = [0x00, 0x01, 0x00, 0x01, 0x42, 0x00];
    let label = b"oaep-test-label";
    let em_tricky = eme_oaep_encode(hash, &mut rng, &tricky_msg, k, label).unwrap();
    assert_eq!(
        eme_oaep_decode(hash, &em_tricky, label).unwrap(),
        tricky_msg
    );

    let expected_err = Err(CryptoError::StrError("rsa: decryption error"));

    // Invalid: too short (< 2*h_len + 2).
    assert_eq!(
        eme_oaep_decode(hash, &em_empty_min[..min_k - 1], &[]),
        expected_err
    );

    // Invalid: em[0] != 0x00.
    let mut bad_em0 = em_max.clone();
    bad_em0[0] = 0x01;
    assert_eq!(eme_oaep_decode(hash, &bad_em0, &[]), expected_err);

    // Invalid: corrupted l_hash (wrong label and directly corrupted l_hash byte).
    assert_eq!(
        eme_oaep_decode(hash, &em_tricky, b"wrong-label"),
        expected_err
    );
    let l_hash = digest(hash, &[&[]]).unwrap();
    let seed = [0x33u8; 32];
    let db_len = k - 1 - h_len;
    let mut bad_lhash_db = alloc::vec![0u8; db_len];
    bad_lhash_db[..h_len].copy_from_slice(&l_hash);
    bad_lhash_db[0] ^= 0x01;
    bad_lhash_db[h_len + 5] = 0x01;
    let em_bad_lhash = mask_oaep(0x00, &seed, &bad_lhash_db);
    assert_eq!(eme_oaep_decode(hash, &em_bad_lhash, &[]), expected_err);

    // Invalid: non-zero, non-one byte before 0x01 separator.
    for (pos, byte) in [(h_len, 0x02u8), (h_len + 4, 0xffu8)] {
        let mut bad_ps_db = alloc::vec![0u8; db_len];
        bad_ps_db[..h_len].copy_from_slice(&l_hash);
        bad_ps_db[pos] = byte;
        bad_ps_db[h_len + 5] = 0x01;
        bad_ps_db[h_len + 6..h_len + 10].copy_from_slice(b"data");
        let em_bad_ps = mask_oaep(0x00, &seed, &bad_ps_db);
        assert_eq!(
            eme_oaep_decode(hash, &em_bad_ps, &[]),
            expected_err,
            "accepted non-zero PS byte {byte:#x} at {pos}"
        );
    }

    // Invalid: missing 0x01 separator (all zeros after l_hash).
    let mut no_sep_db = alloc::vec![0u8; db_len];
    no_sep_db[..h_len].copy_from_slice(&l_hash);
    let em_no_sep = mask_oaep(0x00, &seed, &no_sep_db);
    assert_eq!(eme_oaep_decode(hash, &em_no_sep, &[]), expected_err);
}

#[test]
fn blinded_crt_vs_non_crt_equivalence() {
    let (n, e, d, p, q, dp, dq, qinv) =
        der::parse_pkcs8_rsa_private_key(&hex_bytes(PRIV_DER)).unwrap();

    let crt_key = RsaPrivateKey::from_components(
        &n,
        &e,
        &d,
        Some(&p),
        Some(&q),
        Some(&dp),
        Some(&dq),
        Some(&qinv),
    )
    .unwrap();
    let no_crt_key =
        RsaPrivateKey::from_components(&n, &e, &d, None, None, None, None, None).unwrap();

    // Also build a CRT key with p < q (swapped factors) to exercise m2 >= p
    // reduction before constant-time modular subtraction.
    let p_bn = Bn::from_be_bytes(&p);
    let q_bn = Bn::from_be_bytes(&q);
    let swapped_qinv = p_bn.mod_inverse(&q_bn).unwrap().to_be_bytes();
    let swapped_crt_key = RsaPrivateKey::from_components(
        &n,
        &e,
        &d,
        Some(&q),
        Some(&p),
        Some(&dq),
        Some(&dp),
        Some(&swapped_qinv),
    )
    .unwrap();

    let msg = hex_bytes(MSG);
    let ct_pkcs1 = hex_bytes(CT_PKCS1);
    let ct_oaep = hex_bytes(CT_OAEP);
    let expected_sig = hex_bytes(SIG256);

    let mut rng = TestRng(0x611d_cafe_1234);

    for key in [&crt_key, &no_crt_key, &swapped_crt_key] {
        assert_eq!(key.decrypt_pkcs1v15(&ct_pkcs1).unwrap(), msg);
        assert_eq!(
            key.decrypt_pkcs1v15_blinded(&ct_pkcs1, &mut rng).unwrap(),
            msg
        );

        assert_eq!(key.decrypt_oaep(sha256(), &ct_oaep).unwrap(), msg);
        assert_eq!(
            key.decrypt_oaep_blinded(sha256(), &ct_oaep, &mut rng)
                .unwrap(),
            msg
        );

        assert_eq!(key.sign_pkcs1v15(sha256(), &msg).unwrap(), expected_sig);
        assert_eq!(
            key.sign_pkcs1v15_blinded(sha256(), &msg, &mut rng).unwrap(),
            expected_sig
        );
    }

    let raw_crt = crt_key.decrypt_raw(&ct_pkcs1).unwrap();
    let raw_no_crt = no_crt_key.decrypt_raw(&ct_pkcs1).unwrap();
    let raw_swapped = swapped_crt_key.decrypt_raw(&ct_pkcs1).unwrap();
    let raw_blinded = crt_key.decrypt_raw_blinded(&ct_pkcs1, &mut rng).unwrap();
    let raw_no_crt_blinded = no_crt_key.decrypt_raw_blinded(&ct_pkcs1, &mut rng).unwrap();
    assert_eq!(raw_crt, raw_no_crt);
    assert_eq!(raw_crt, raw_swapped);
    assert_eq!(raw_crt, raw_blinded);
    assert_eq!(raw_crt, raw_no_crt_blinded);

    // Corrupt `d` on CRT keys so Bellcore fallback would fail if triggered:
    // proves the CRT path succeeds on its own rather than silently falling back.
    let mut crt_only = crt_key.clone();
    crt_only.d.limbs[0] ^= 1;
    let mut swapped_crt_only = swapped_crt_key.clone();
    swapped_crt_only.d.limbs[0] ^= 1;
    for key in [&crt_only, &swapped_crt_only] {
        assert_eq!(key.decrypt_pkcs1v15(&ct_pkcs1).unwrap(), msg);
        assert_eq!(
            key.decrypt_pkcs1v15_blinded(&ct_pkcs1, &mut rng).unwrap(),
            msg
        );
        assert_eq!(key.decrypt_oaep(sha256(), &ct_oaep).unwrap(), msg);
        assert_eq!(key.sign_pkcs1v15(sha256(), &msg).unwrap(), expected_sig);
    }

    // Deterministically exercise `m2 >= p` reduction in `crt_mod_pow` on the
    // swapped CRT key (where `p_swap < q_swap`).
    let p_swap = swapped_crt_key.p.as_ref().unwrap();
    let q_swap = swapped_crt_key.q.as_ref().unwrap();
    let dp_swap = swapped_crt_key.dp.as_ref().unwrap();
    let dq_swap = swapped_crt_key.dq.as_ref().unwrap();
    let qinv_swap = swapped_crt_key.qinv.as_ref().unwrap();
    let target_m = p_swap.add(&Bn::one());
    assert!(target_m.lt(q_swap));
    let c_work = target_m
        .mod_pow(&swapped_crt_key.public.e, &swapped_crt_key.public.n)
        .unwrap();
    let got_m =
        RsaPrivateKey::crt_mod_pow(&c_work, p_swap, q_swap, dp_swap, dq_swap, qinv_swap).unwrap();
    assert_eq!(*got_m, target_m);
}

#[test]
fn bellcore_crt_fault_detection_and_fallback() {
    let ct_pkcs1 = hex_bytes(CT_PKCS1);
    let msg = hex_bytes(MSG);
    let mut rng = TestRng(0xfa01_7000_1111);
    let expected_err = Err(CryptoError::StrError("rsa: decryption error"));

    // Intact CRT with faulted d must succeed via CRT without invoking fallback.
    let mut intact_crt_faulted_d = private_key();
    intact_crt_faulted_d.d.limbs[0] ^= 1;
    assert_eq!(
        intact_crt_faulted_d.decrypt_pkcs1v15(&ct_pkcs1).unwrap(),
        msg
    );

    // Fault injected into dp, dq, or qinv while d remains intact: Bellcore
    // verification must detect the CRT fault and transparently fall back to d.
    for mutate in [
        (|k: &mut RsaPrivateKey| k.dp.as_mut().unwrap().limbs[0] ^= 1) as fn(&mut RsaPrivateKey),
        |k: &mut RsaPrivateKey| k.dq.as_mut().unwrap().limbs[0] ^= 1,
        |k: &mut RsaPrivateKey| k.qinv.as_mut().unwrap().limbs[0] ^= 1,
    ] {
        let mut faulted_crt = private_key();
        mutate(&mut faulted_crt);
        assert_eq!(faulted_crt.decrypt_pkcs1v15(&ct_pkcs1).unwrap(), msg);
        assert_eq!(
            faulted_crt
                .decrypt_pkcs1v15_blinded(&ct_pkcs1, &mut rng)
                .unwrap(),
            msg
        );
    }

    // Fault injected into both dp and d: fallback verification also fails and
    // must return the uniform decryption error instead of leaking a faulty result.
    let mut both_faulted = private_key();
    both_faulted.dp.as_mut().unwrap().limbs[0] ^= 1;
    both_faulted.d.limbs[0] ^= 1;
    assert_eq!(both_faulted.decrypt_raw(&ct_pkcs1), expected_err);
    assert_eq!(
        both_faulted.decrypt_raw_blinded(&ct_pkcs1, &mut rng),
        expected_err
    );
}

#[test]
fn decrypt_raw_tiny_modulus_and_blinding_rng_fallback() {
    struct CountingStagedRng {
        zero_draws: usize,
        valid_byte: u8,
        calls: usize,
    }
    impl Rng for CountingStagedRng {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            let b = if self.calls < self.zero_draws {
                0x00
            } else {
                self.valid_byte
            };
            self.calls += 1;
            out.fill(b);
        }
    }

    // Degenerate tiny odd modulus n = 3 (<= 3): skips blinding without polling RNG.
    let tiny =
        RsaPrivateKey::from_components(&[3], &[1], &[1], None, None, None, None, None).unwrap();
    let mut tiny_rng = CountingStagedRng {
        zero_draws: 0,
        valid_byte: 2,
        calls: 0,
    };
    assert_eq!(tiny.decrypt_raw(&[2]).unwrap(), alloc::vec![2]);
    assert_eq!(
        tiny.decrypt_raw_blinded(&[2], &mut tiny_rng).unwrap(),
        alloc::vec![2]
    );
    assert_eq!(tiny_rng.calls, 0, "n <= 3 must skip blinding RNG");

    let small = RsaPrivateKey::from_components(
        &[15],
        &[3],
        &[3],
        Some(&[5]),
        Some(&[3]),
        Some(&[3]),
        Some(&[1]),
        Some(&[2]), // 3^-1 mod 5 = 2
    )
    .unwrap();

    // Exhausting RNG_ATTEMPTS (64) with an all-zero RNG falls back to deterministic
    // HMAC blinding instead of failing (2^3 mod 15 = 8; 8^3 mod 15 = 2).
    let mut zero_rng = CountingStagedRng {
        zero_draws: usize::MAX,
        valid_byte: 0,
        calls: 0,
    };
    assert_eq!(
        small.decrypt_raw_blinded(&[8], &mut zero_rng).unwrap(),
        alloc::vec![2]
    );
    assert_eq!(
        zero_rng.calls, 64,
        "must exhaust RNG_ATTEMPTS before HMAC fallback"
    );

    // Boundary: 63 zero draws followed by coprime r = 2 on attempt 64 succeeds via RNG.
    let mut staged_rng = CountingStagedRng {
        zero_draws: 63,
        valid_byte: 2,
        calls: 0,
    };
    assert_eq!(
        small.decrypt_raw_blinded(&[8], &mut staged_rng).unwrap(),
        alloc::vec![2]
    );
    assert_eq!(staged_rng.calls, 64);
}
