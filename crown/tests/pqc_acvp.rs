#![cfg(feature = "pqc")]

//! FIPS 203 / 204 / 205 edge and conformance checks for ML-KEM, ML-DSA and SLH-DSA.
//!
//! Happy-path KATs live next to the implementations. This suite pins the
//! rejection and implicit-rejection behavior those KATs do not cover.

use crown::core::{ExtendableOutput, Update, XofReader};
use crown::error::CryptoError;
use crown::hash::sha3;
use crown::ml_dsa::{MlDsaPrivateKey, MlDsaPublicKey, MlDsaVariant};
use crown::ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant};
use crown::rng::CryptoRng;
use crown::slh_dsa::{SlhDsaPrivateKey, SlhDsaPublicKey, SlhDsaVariant};

/// DER encoding of the SHA-256 OID (`2.16.840.1.101.3.4.2.1`), including tag and length.
const SHA256_OID_DER: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];

struct TestRng(u64);

impl CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> crown::error::CryptoResult<()> {
        for byte in out.iter_mut() {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

fn shake256_32(data: &[u8]) -> [u8; 32] {
    let mut hasher = sha3::new_shake256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize_xof().squeeze(&mut out);
    out
}

/// Plant a 12-bit coefficient of `3329` (q) at the start of a polynomial.
fn plant_modulus_overflow(bytes: &mut [u8]) {
    // ByteDecode_12 consumes little-endian bits. 3329 = 0x0D01.
    bytes[0] = 0x01;
    bytes[1] = (bytes[1] & 0xF0) | 0x0D;
}

fn kem_variants() -> [MlKemVariant; 3] {
    [
        MlKemVariant::MlKem512,
        MlKemVariant::MlKem768,
        MlKemVariant::MlKem1024,
    ]
}

fn dsa_variants() -> [MlDsaVariant; 3] {
    [
        MlDsaVariant::MlDsa44,
        MlDsaVariant::MlDsa65,
        MlDsaVariant::MlDsa87,
    ]
}

#[test]
fn ml_kem_deterministic_roundtrip_and_length_rejection() {
    let message = [0x11u8; 32];
    for variant in kem_variants() {
        let mut seed = [0u8; 64];
        seed[0] = variant.public_key_len() as u8;
        seed[32] = 0x5A;
        let sk = MlKemPrivateKey::from_seed(variant, &seed).expect("keygen");
        let pk = sk.public_key();
        assert_eq!(pk.as_bytes().len(), variant.public_key_len());
        assert_eq!(sk.as_bytes().len(), variant.private_key_len());

        let again = MlKemPrivateKey::from_bytes(variant, sk.as_bytes()).expect("sk parse");
        assert_eq!(again.public_key().as_bytes(), pk.as_bytes());
        assert!(MlKemPublicKey::from_bytes(variant, pk.as_bytes()).is_ok());

        let (ct, ss) = pk.encapsulate_deterministic(&message).expect("encap");
        assert_eq!(ct.len(), variant.ciphertext_len());
        assert_eq!(sk.decapsulate(&ct).unwrap().as_bytes(), ss.as_bytes());

        assert!(
            MlKemPublicKey::from_bytes(variant, &pk.as_bytes()[..pk.as_bytes().len() - 1]).is_err()
        );
        assert!(MlKemPrivateKey::from_bytes(variant, &sk.as_bytes()[..8]).is_err());
        assert!(matches!(
            sk.decapsulate(&ct[..ct.len() - 1]),
            Err(CryptoError::InvalidLength)
        ));
        assert!(matches!(
            sk.decapsulate(&[0u8; 0]),
            Err(CryptoError::InvalidLength)
        ));
    }
}

#[test]
fn ml_kem_rejects_modulus_overflow_and_embedded_hash_mismatch() {
    for variant in kem_variants() {
        let seed = [0x42u8; 64];
        let sk = MlKemPrivateKey::from_seed(variant, &seed).unwrap();
        let pk = sk.public_key();

        let mut bad_pk = pk.as_bytes().to_vec();
        plant_modulus_overflow(&mut bad_pk);
        assert!(matches!(
            MlKemPublicKey::from_bytes(variant, &bad_pk),
            Err(CryptoError::InvalidKey(_))
        ));

        let mut bad_sk = sk.as_bytes().to_vec();
        plant_modulus_overflow(&mut bad_sk);
        assert!(matches!(
            MlKemPrivateKey::from_bytes(variant, &bad_sk),
            Err(CryptoError::InvalidKey(_))
        ));

        // Embedded ek stays valid; only H(ek) is corrupted.
        // Layout is dk || ek || H(ek) || z, so H(ek) occupies the 32 bytes before z.
        let hash_at = sk.as_bytes().len() - 64;
        let mut mismatched = sk.as_bytes().to_vec();
        mismatched[hash_at] ^= 0xFF;
        assert!(matches!(
            MlKemPrivateKey::from_bytes(variant, &mismatched),
            Err(CryptoError::InvalidKey(_))
        ));
    }
}

#[test]
fn ml_kem_implicit_rejection_is_deterministic_and_input_bound() {
    for variant in kem_variants() {
        let mut seed = [0u8; 64];
        seed[63] = 0xA5;
        let sk = MlKemPrivateKey::from_seed(variant, &seed).unwrap();
        let pk = sk.public_key();
        let (ct, honest) = pk.encapsulate_deterministic(&[0x22; 32]).unwrap();
        let z = &sk.as_bytes()[sk.as_bytes().len() - 32..];

        let mut secrets = Vec::new();
        for position in [0usize, 1, ct.len() / 2, ct.len() - 1] {
            let mut tampered = ct.clone();
            tampered[position] ^= 0x01;
            let first = sk.decapsulate(&tampered).unwrap();
            let second = sk.decapsulate(&tampered).unwrap();
            assert_eq!(first.as_bytes(), second.as_bytes());
            assert_ne!(first.as_bytes(), honest.as_bytes());

            let mut j_in = Vec::with_capacity(32 + tampered.len());
            j_in.extend_from_slice(z);
            j_in.extend_from_slice(&tampered);
            assert_eq!(first.as_bytes(), &shake256_32(&j_in));
            secrets.push(*first.as_bytes());
        }
        // Distinct ciphertext bytes must not collapse to one rejection secret.
        assert_ne!(secrets[0], secrets[1]);
        assert_ne!(secrets[0], secrets[2]);
        assert_ne!(secrets[2], secrets[3]);
    }
}

#[test]
fn ml_dsa_sign_verify_context_tr_prehash_and_mu() {
    let message = b"fips-204-acvp";
    let prehash = b"prehashed-digest-material!!";
    for variant in dsa_variants() {
        let mut seed = [0x33u8; 32];
        seed[0] = match variant {
            MlDsaVariant::MlDsa44 => 44,
            MlDsaVariant::MlDsa65 => 65,
            MlDsaVariant::MlDsa87 => 87,
            _ => 0,
        };
        let sk = MlDsaPrivateKey::from_seed(variant, &seed).unwrap();
        let pk = sk.public_key();
        assert_eq!(pk.as_bytes().len(), crown::ml_dsa::public_key_size(variant));
        assert_eq!(
            sk.to_bytes().len(),
            crown::ml_dsa::private_key_size(variant)
        );

        let det = sk.sign(message, b"", None).unwrap();
        pk.verify(message, b"", &det).unwrap();
        assert_eq!(det.len(), crown::ml_dsa::signature_size(variant));

        let rnd = [0x7Eu8; 32];
        let hedged = sk.sign(message, b"ctx", Some(&rnd)).unwrap();
        let det_ctx = sk.sign(message, b"ctx", None).unwrap();
        assert_ne!(hedged, det_ctx);
        pk.verify(message, b"ctx", &hedged).unwrap();
        pk.verify(message, b"ctx", &det_ctx).unwrap();
        assert!(pk.verify(message, b"", &hedged).is_err());

        let mut rng = TestRng(0xD5A0_0001);
        let fresh = sk.sign_hedged(message, b"ctx", &mut rng).unwrap();
        pk.verify(message, b"ctx", &fresh).unwrap();

        let ctx_ok = vec![0x61u8; 255];
        let sig_ok = sk.sign(message, &ctx_ok, None).unwrap();
        pk.verify(message, &ctx_ok, &sig_ok).unwrap();
        let ctx_bad = vec![0u8; 256];
        assert!(matches!(
            sk.sign(message, &ctx_bad, None),
            Err(CryptoError::InvalidParameter(_))
        ));
        assert!(matches!(
            pk.verify(message, &ctx_bad, &det),
            Err(CryptoError::InvalidParameter(_))
        ));

        // rho (32) || K (32) || tr (64) || ...
        let mut bad_tr = sk.to_bytes();
        bad_tr[64] ^= 0xFF;
        assert!(matches!(
            MlDsaPrivateKey::from_bytes(variant, &bad_tr),
            Err(CryptoError::InvalidKey(_))
        ));
        assert!(MlDsaPrivateKey::from_bytes(variant, sk.to_bytes().as_slice()).is_ok());

        let sig_ph = sk
            .sign_prehashed_oid(SHA256_OID_DER, prehash, b"ph", None)
            .unwrap();
        pk.verify_prehashed_oid(SHA256_OID_DER, prehash, b"ph", &sig_ph)
            .unwrap();
        assert!(pk
            .verify_prehashed_oid(SHA256_OID_DER, prehash, b"other", &sig_ph)
            .is_err());
        assert!(pk.verify(prehash, b"ph", &sig_ph).is_err());

        let mu = [0x5Cu8; 64];
        let sig_mu = sk.sign_mu(&mu, None).unwrap();
        pk.verify_mu(&mu, &sig_mu).unwrap();
        let mut wrong_mu = mu;
        wrong_mu[63] ^= 1;
        assert!(pk.verify_mu(&wrong_mu, &sig_mu).is_err());

        let mut flipped = det.clone();
        flipped[10] ^= 0x80;
        assert!(pk.verify(message, b"", &flipped).is_err());
        assert!(pk.verify(b"other message", b"", &det).is_err());

        assert!(MlDsaPublicKey::from_bytes(variant, &[0u8; 4]).is_err());
        assert!(MlDsaPrivateKey::from_bytes(variant, &[0u8; 4]).is_err());
        assert!(pk.verify(message, b"", &[0u8; 8]).is_err());
        assert!(matches!(
            sk.sign_mu(&[0u8; 32], None),
            Err(CryptoError::InvalidParameter(_))
        ));
    }
}

#[test]
fn slh_dsa_parameter_sets_sign_verify_and_reject() {
    let message = b"fips-205";
    for variant in SlhDsaVariant::all() {
        let n = variant.private_key_len() / 4;
        let mut seed = vec![0x21u8; 3 * n];
        seed[0] = n as u8;
        let sk = SlhDsaPrivateKey::from_seed(*variant, &seed).expect("slh keygen");
        let pk = sk.public_key();
        assert_eq!(pk.as_bytes().len(), variant.public_key_len());
        assert_eq!(sk.as_bytes().len(), variant.private_key_len());

        let sig = sk.sign(message, b"", false).unwrap();
        assert_eq!(sig.len(), variant.signature_len());
        pk.verify(message, b"", &sig, false).unwrap();

        let mut flipped = sig.clone();
        flipped[0] ^= 0x01;
        assert!(pk.verify(message, b"", &flipped, false).is_err());
        assert!(pk.verify(b"tampered", b"", &sig, false).is_err());

        let too_long = vec![0u8; 256];
        assert!(matches!(
            sk.sign(message, &too_long, false),
            Err(CryptoError::InvalidLength)
        ));
        assert!(matches!(
            pk.verify(message, &too_long, &sig, false),
            Err(CryptoError::InvalidLength)
        ));

        assert!(SlhDsaPublicKey::from_bytes(*variant, &[0u8; 3]).is_err());
        assert!(SlhDsaPrivateKey::from_bytes(*variant, &[0u8; 3]).is_err());
        assert!(pk
            .verify(message, b"", &sig[..sig.len() - 1], false)
            .is_err());

        // Hedged signing and the 255-byte context boundary on every fast (`f`)
        // set plus the category-1 `s` sets. Larger `s` sets already signed once
        // above; a second signature would dominate the suite.
        let fast = variant.name().ends_with('f')
            || matches!(
                variant,
                SlhDsaVariant::Sha2_128s | SlhDsaVariant::Shake_128s
            );
        if fast {
            let ctx = vec![0x62u8; 255];
            let sig_ctx = sk.sign(message, &ctx, false).unwrap();
            pk.verify(message, &ctx, &sig_ctx, false).unwrap();
            assert!(pk.verify(message, b"", &sig_ctx, false).is_err());

            let mut rng = TestRng(0x511D_0000 + n as u64);
            let hedged = sk.sign_hedged(message, b"hedge", &mut rng).unwrap();
            pk.verify(message, b"hedge", &hedged, false).unwrap();
            let pure = sk.sign(message, b"hedge", false).unwrap();
            assert_ne!(hedged, pure);
        }
    }
}
