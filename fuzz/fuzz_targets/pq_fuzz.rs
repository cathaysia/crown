#![no_main]

//! Post-quantum fuzzing: ML-KEM, ML-DSA and SLH-DSA round trips, implicit
//! rejection on corrupted ciphertexts, key parse/serialize round trips and
//! verification on attacker-controlled keys and signatures.

use arbitrary::Arbitrary;
use crown::ml_dsa::{self, MlDsaPrivateKey, MlDsaPublicKey, MlDsaVariant};
use crown::ml_kem::{MlKemPrivateKey, MlKemVariant};
use crown::slh_dsa::{SlhDsaPrivateKey, SlhDsaPublicKey, SlhDsaVariant};
use libfuzzer_sys::fuzz_target;

#[path = "common/det_rng.rs"]
mod common;

#[derive(Arbitrary, Debug)]
enum Action {
    MlKem {
        variant: u8,
        seed: Vec<u8>,
        m: Vec<u8>,
        corrupt: bool,
    },
    MlKemDecapsFuzzed {
        variant: u8,
        sk: Vec<u8>,
        ct: Vec<u8>,
    },
    MlDsa {
        variant: u8,
        seed: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        hedge: bool,
    },
    MlDsaVerifyFuzzed {
        variant: u8,
        pk: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        sig: Vec<u8>,
    },
    MlDsaKeyRoundTrip {
        variant: u8,
        sk: Vec<u8>,
    },
    SlhDsa {
        variant: u8,
        seed: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        prehash: bool,
    },
    SlhDsaVerifyFuzzed {
        variant: u8,
        pk: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        sig: Vec<u8>,
        prehash: bool,
    },
}

fn ml_kem_variant(id: u8) -> MlKemVariant {
    match id % 3 {
        0 => MlKemVariant::MlKem512,
        1 => MlKemVariant::MlKem768,
        _ => MlKemVariant::MlKem1024,
    }
}

fn ml_dsa_variant(id: u8) -> MlDsaVariant {
    match id % 3 {
        0 => MlDsaVariant::MlDsa44,
        1 => MlDsaVariant::MlDsa65,
        _ => MlDsaVariant::MlDsa87,
    }
}

fn slh_variant(id: u8) -> SlhDsaVariant {
    let all = SlhDsaVariant::all();
    all[id as usize % all.len()]
}

fuzz_target!(|action: Action| {
    match action {
        Action::MlKem {
            variant,
            seed,
            m,
            corrupt,
        } => {
            let variant = ml_kem_variant(variant);
            let seed: [u8; 64] = common::fixed(&seed);
            let m: [u8; 32] = common::fixed(&m);
            let sk = MlKemPrivateKey::from_seed(variant, &seed).unwrap();
            let pk = sk.public_key();
            let (ct, ss) = pk.encapsulate_deterministic(&m).unwrap();
            assert_eq!(sk.decapsulate(&ct).unwrap(), ss, "ml-kem mismatch");
            if corrupt && !ct.is_empty() {
                let mut bad = ct.clone();
                bad[0] ^= 0x40;
                let rejected = sk.decapsulate(&bad).unwrap();
                assert_ne!(rejected, ss, "corrupted ciphertext accepted");
            }
        }
        Action::MlKemDecapsFuzzed { variant, sk, ct } => {
            let variant = ml_kem_variant(variant);
            if let Ok(sk) = MlKemPrivateKey::from_bytes(variant, &sk) {
                let mut ct = ct;
                ct.resize(variant.ciphertext_len(), 0);
                let _ = sk.decapsulate(&ct);
            }
        }
        Action::MlDsa {
            variant,
            seed,
            msg,
            ctx,
            hedge,
        } => {
            let variant = ml_dsa_variant(variant);
            let seed: [u8; 32] = common::fixed(&seed);
            let ctx = &ctx[..ctx.len().min(255)];
            let sk = MlDsaPrivateKey::from_seed(variant, &seed).unwrap();
            let pk = sk.public_key();
            if let Ok(sig) = sk.sign(&msg, ctx, None) {
                assert_eq!(sig.len(), ml_dsa::signature_size(variant));
                assert!(
                    pk.verify(&msg, ctx, &sig).is_ok(),
                    "ml-dsa verify rejected its own signature"
                );
            }
            if hedge {
                let rnd: [u8; 32] = common::fixed(b"hedge");
                if let Ok(sig) = sk.sign(&msg, ctx, Some(&rnd)) {
                    assert!(
                        pk.verify(&msg, ctx, &sig).is_ok(),
                        "ml-dsa hedged verify rejected its own signature"
                    );
                }
            }
        }
        Action::MlDsaVerifyFuzzed {
            variant,
            pk,
            msg,
            ctx,
            sig,
        } => {
            let variant = ml_dsa_variant(variant);
            if let Ok(pk) = MlDsaPublicKey::from_bytes(variant, &pk) {
                let ctx = &ctx[..ctx.len().min(255)];
                let _ = pk.verify(&msg, ctx, &sig);
            }
        }
        Action::MlDsaKeyRoundTrip { variant, sk } => {
            let variant = ml_dsa_variant(variant);
            let mut bytes = sk;
            bytes.resize(ml_dsa::private_key_size(variant), 0);
            if let Ok(sk) = MlDsaPrivateKey::from_bytes(variant, &bytes) {
                assert_eq!(
                    sk.to_bytes().as_slice(),
                    bytes.as_slice(),
                    "ml-dsa sk round trip mismatch"
                );
                let _ = sk.public_key();
            }
        }
        Action::SlhDsa {
            variant,
            seed,
            msg,
            ctx,
            prehash,
        } => {
            let variant = slh_variant(variant);
            let n = variant.public_key_len() / 2;
            let full_seed = common::fixed::<96>(&seed);
            let sk = SlhDsaPrivateKey::from_seed(variant, &full_seed[..3 * n]).unwrap();
            let pk = sk.public_key();
            if ctx.len() > crown::slh_dsa::MAX_CONTEXT_STRING_LEN {
                assert!(
                    sk.sign(&msg, &ctx, prehash).is_err(),
                    "slh-dsa accepted oversized context string"
                );
                return;
            }
            let sig = sk.sign(&msg, &ctx, prehash).unwrap();
            assert!(
                pk.verify(&msg, &ctx, &sig, prehash).is_ok(),
                "slh-dsa verify rejected its own signature ({:?})",
                variant
            );
            let mut bad = sig.clone();
            let at = msg.first().copied().unwrap_or(0) as usize % bad.len();
            bad[at] ^= 1;
            assert!(
                pk.verify(&msg, &ctx, &bad, prehash).is_err(),
                "slh-dsa verify accepted a mutated signature ({:?})",
                variant
            );
            assert_eq!(
                sk.public_key().to_bytes(),
                pk.to_bytes(),
                "slh-dsa pk mismatch"
            );
        }
        Action::SlhDsaVerifyFuzzed {
            variant,
            pk,
            msg,
            ctx,
            sig,
            prehash,
        } => {
            let variant = slh_variant(variant);
            if let Ok(pk) = SlhDsaPublicKey::from_bytes(variant, &pk) {
                let _ = pk.verify(&msg, &ctx, &sig, prehash);
            }
        }
    }
});
