#![no_main]

//! Elliptic-curve fuzzing: ECDSA/ECDH over P-256/384/521, SM2, Ed25519,
//! Ed448, X25519 and X448. Signatures round trip against verify; key
//! agreement is checked for symmetry; parsers must reject garbage without
//! panicking.

use arbitrary::Arbitrary;
use crown::ecdsa::CurveId;
use crown::internal::bn::Bn;
use crown::internal::ec::{self, Point};
use libfuzzer_sys::fuzz_target;

#[path = "common/det_rng.rs"]
mod common;

use common::DetRng;

#[derive(Arbitrary, Debug)]
enum Action {
    Ecdsa {
        curve: u8,
        hash: u8,
        d: Vec<u8>,
        msg: Vec<u8>,
        seed: u64,
        mutate: bool,
    },
    Ecdh {
        curve: u8,
        seed_a: u64,
        seed_b: u64,
        peer: Vec<u8>,
    },
    PointRoundTrip {
        curve: u8,
        sec1: Vec<u8>,
    },
    Ed25519 {
        sk: Vec<u8>,
        msg: Vec<u8>,
        flip: u8,
    },
    Ed448 {
        sk: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
    },
    X25519 {
        a: Vec<u8>,
        b: Vec<u8>,
        peer: Vec<u8>,
    },
    X448 {
        a: Vec<u8>,
        b: Vec<u8>,
        peer: Vec<u8>,
    },
    Sm2 {
        d: Vec<u8>,
        msg: Vec<u8>,
        id: Vec<u8>,
        seed: u64,
    },
}

fn curve_of(id: u8) -> CurveId {
    match id % 3 {
        0 => CurveId::P256,
        1 => CurveId::P384,
        _ => CurveId::P521,
    }
}

fuzz_target!(|action: Action| {
    match action {
        Action::Ecdsa {
            curve,
            hash,
            d,
            msg,
            seed,
            mutate,
        } => {
            let id = curve_of(curve);
            let hash = match hash % 3 {
                0 => crown::ecdsa::DigestId::Sha256,
                1 => crown::ecdsa::DigestId::Sha384,
                _ => crown::ecdsa::DigestId::Sha512,
            };
            let d_bytes = &d[..d.len().min(id.field_bytes())];
            let Ok(sk) = crown::ecdsa::EcdsaPrivateKey::from_bytes(id, d_bytes) else {
                return;
            };
            let mut rng = DetRng::new(seed);
            if let Ok(sig) = sk.sign(hash, &msg, &mut rng) {
                let pub_key = sk.public_key();
                assert!(
                    pub_key.verify(hash, &msg, &sig).is_ok(),
                    "ecdsa verify rejected its own signature"
                );
                if mutate {
                    let c = ec::curve(id);
                    let s = Bn::from_be_bytes(&sig.s_bytes());
                    let s2 = s.add(&Bn::one()).modulus(&c.n);
                    if let Ok(mutated) = crown::ecdsa::EcdsaSignature::from_components(
                        &sig.r_bytes(),
                        &s2.to_be_bytes(),
                    ) {
                        assert!(
                            pub_key.verify(hash, &msg, &mutated).is_err(),
                            "ecdsa verify accepted a mutated signature"
                        );
                    }
                }
                let bytes = pub_key.to_sec1_bytes();
                let back = crown::ecdsa::EcdsaPublicKey::from_sec1_bytes(id, &bytes).unwrap();
                assert_eq!(back.to_sec1_bytes(), bytes, "sec1 round trip mismatch");
                let der = sig.to_der();
                assert_eq!(
                    crown::ecdsa::EcdsaSignature::from_der(&der).unwrap(),
                    sig,
                    "ecdsa der round trip mismatch"
                );
            }
        }
        Action::Ecdh {
            curve,
            seed_a,
            seed_b,
            peer,
        } => {
            let id = curve_of(curve);
            let mut rng_a = DetRng::new(seed_a);
            let mut rng_b = DetRng::new(seed_b);
            if let (Ok(a_priv), Ok(b_priv)) = (
                crown::ecdh::EcdhPrivateKey::generate(id, &mut rng_a),
                crown::ecdh::EcdhPrivateKey::generate(id, &mut rng_b),
            ) {
                let a_pub = a_priv.public_key();
                let b_pub = b_priv.public_key();
                let s1 = a_priv.diffie_hellman(&b_pub).unwrap();
                let s2 = b_priv.diffie_hellman(&a_pub).unwrap();
                assert_eq!(s1, s2, "ecdh asymmetry");
                if let Ok(p) = crown::ecdh::EcdhPublicKey::from_sec1_bytes(id, &peer) {
                    let _ = a_priv.diffie_hellman(&p);
                }
            }
        }
        Action::PointRoundTrip { curve, sec1 } => {
            let c = ec::curve(curve_of(curve));
            if let Ok(p) = Point::from_bytes(&c, &sec1) {
                let bytes = p.to_bytes_with(&c);
                let back = Point::from_bytes(&c, &bytes).unwrap();
                assert_eq!(back.to_bytes_with(&c), bytes, "point round trip mismatch");
            }
        }
        Action::Ed25519 { sk, msg, flip } => {
            let sk = crown::ed25519::Ed25519PrivateKey::from_bytes(common::fixed(&sk));
            let public = sk.public_key();
            let sig = sk.sign(&msg);
            assert!(
                public.verify(&msg, &sig).is_ok(),
                "ed25519 verify rejected its own signature"
            );
            let mut bad = sig.to_bytes();
            bad[(flip % 64) as usize] ^= 1;
            let bad = crown::ed25519::Ed25519Signature::from_bytes(bad);
            assert!(
                public.verify(&msg, &bad).is_err(),
                "ed25519 verify accepted a mutated signature"
            );
        }
        Action::Ed448 { sk, msg, ctx } => {
            let sk = crown::ed448::Ed448PrivateKey::from_bytes(common::fixed(&sk));
            let public = sk.public_key();
            let ctx = &ctx[..ctx.len().min(255)];
            let sig = sk.sign(&msg, ctx).unwrap();
            assert!(
                public.verify(&msg, ctx, &sig).is_ok(),
                "ed448 verify rejected its own signature"
            );
            let pre = crown::ed448::prehash(&msg);
            let sig_ph = sk.sign_ph(&pre, ctx).unwrap();
            assert!(
                public.verify_ph(&pre, ctx, &sig_ph).is_ok(),
                "ed448ph verify rejected its own signature"
            );
        }
        Action::X25519 { a, b, peer } => {
            let a = crown::x25519::X25519PrivateKey::from_bytes(common::fixed(&a));
            let b = crown::x25519::X25519PrivateKey::from_bytes(common::fixed(&b));
            let a_pub = a.public_key();
            let b_pub = b.public_key();
            let s1 = a.diffie_hellman(&b_pub);
            let s2 = b.diffie_hellman(&a_pub);
            assert_eq!(s1, s2, "x25519 asymmetry");
            let peer_bytes: [u8; 32] = common::fixed(&peer);
            let peer_pk = crown::x25519::X25519PublicKey::from_bytes(peer_bytes);
            let shared = a.diffie_hellman(&peer_pk);
            if peer_bytes.iter().all(|&x| x == 0) {
                assert!(shared.is_err(), "all-zero x25519 shared secret");
            }
        }
        Action::X448 { a, b, peer } => {
            let a = crown::x448::X448PrivateKey::from_bytes(common::fixed(&a));
            let b = crown::x448::X448PrivateKey::from_bytes(common::fixed(&b));
            let a_pub = a.public_key();
            let b_pub = b.public_key();
            let s1 = a.diffie_hellman(&b_pub);
            let s2 = b.diffie_hellman(&a_pub);
            assert_eq!(s1, s2, "x448 asymmetry");
            let peer_bytes: [u8; 56] = common::fixed(&peer);
            let peer_pk = crown::x448::X448PublicKey::from_bytes(peer_bytes);
            let shared = a.diffie_hellman(&peer_pk);
            if peer_bytes.iter().all(|&x| x == 0) {
                assert!(shared.is_err(), "all-zero x448 shared secret");
            }
        }
        Action::Sm2 { d, msg, id, seed } => {
            let d_bytes = &d[..d.len().min(32)];
            let Ok(sk) = crown::sm2::Sm2PrivateKey::from_bytes(d_bytes) else {
                return;
            };
            let pub_key = sk.public_key();
            let mut rng = DetRng::new(seed);
            if let Ok(sig) = sk.sign(&msg, &id, &mut rng) {
                assert!(
                    pub_key.verify(&msg, &id, &sig).is_ok(),
                    "sm2 verify rejected its own signature"
                );
                let _ = pub_key.compute_za(&id);
            }
            if let Ok(sig) = sk.sign_default_id(&msg, &mut rng) {
                assert!(
                    pub_key.verify_default_id(&msg, &sig).is_ok(),
                    "sm2 default-id verify rejected its own signature"
                );
            }
        }
    }
});
