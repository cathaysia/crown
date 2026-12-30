#![no_main]

//! Elliptic-curve fuzzing: ECDSA/ECDH over P-256/384/521, SM2 (sign/crypt/kap),
//! Ed25519 (verify/verify_strict/verify_batch), Ed448 (verify/verify_strict/verify_batch),
//! X25519, X448, and HPKE (RFC 9180). Signatures round trip against verify; key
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
struct RawEd448Item {
    pk: Vec<u8>,
    sig: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
}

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
        fuzzed_pk: Vec<u8>,
        fuzzed_sig: Vec<u8>,
    },
    Ed25519Batch {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        seed: u64,
        raw_batch: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    },
    Ed448 {
        sk: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        flip: u8,
        fuzzed_pk: Vec<u8>,
        fuzzed_sig: Vec<u8>,
    },
    Ed448Batch {
        entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
        seed: u64,
        raw_batch: Vec<RawEd448Item>,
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
    Sm2CryptFuzzed {
        d: Vec<u8>,
        ct: Vec<u8>,
    },
    Sm2Kap {
        seed_a: u64,
        seed_b: u64,
        id_a: Vec<u8>,
        id_b: Vec<u8>,
        klen: u8,
        peer_static: Vec<u8>,
        peer_eph: Vec<u8>,
        peer_tag: Vec<u8>,
    },
    Hpke {
        kem: u8,
        kdf: u8,
        aead: u8,
        ikm_r: Vec<u8>,
        ikm_e: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
        pt: Vec<u8>,
        exp_ctx: Vec<u8>,
        enc_fuzz: Vec<u8>,
        ct_fuzz: Vec<u8>,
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
        Action::Ed25519 {
            sk,
            msg,
            flip,
            fuzzed_pk,
            fuzzed_sig,
        } => {
            let sk = crown::ed25519::Ed25519PrivateKey::from_bytes(common::fixed(&sk));
            let public = sk.public_key();
            let sig = sk.sign(&msg);
            assert!(
                public.verify(&msg, &sig).is_ok(),
                "ed25519 verify rejected its own signature"
            );
            assert!(
                public.verify_strict(&msg, &sig).is_ok(),
                "ed25519 verify_strict rejected its own signature"
            );
            let mut bad = sig.to_bytes();
            bad[(flip % 64) as usize] ^= 1;
            let bad = crown::ed25519::Ed25519Signature::from_bytes(bad);
            assert!(
                public.verify(&msg, &bad).is_err(),
                "ed25519 verify accepted a mutated signature"
            );
            assert!(
                public.verify_strict(&msg, &bad).is_err(),
                "ed25519 verify_strict accepted a mutated signature"
            );
            // Fuzz arbitrary attacker public keys and signatures.
            let atk_pk = crown::ed25519::Ed25519PublicKey::from_bytes(common::fixed(&fuzzed_pk));
            let atk_sig = crown::ed25519::Ed25519Signature::from_bytes(common::fixed(&fuzzed_sig));
            let _ = atk_pk.verify(&msg, &atk_sig);
            let _ = atk_pk.verify_strict(&msg, &atk_sig);
        }
        Action::Ed25519Batch {
            entries,
            seed,
            raw_batch,
        } => {
            let mut rng = DetRng::new(seed);
            let mut owned = Vec::new();
            for (sk_bytes, msg) in entries.iter().take(8) {
                let sk = crown::ed25519::Ed25519PrivateKey::from_bytes(common::fixed(sk_bytes));
                let pk = sk.public_key();
                let sig = sk.sign(msg);
                owned.push((pk, sig, msg.as_slice()));
            }
            let refs: Vec<_> = owned.iter().map(|(pk, sig, m)| (pk, sig, *m)).collect();
            assert!(
                crown::ed25519::verify_batch(&refs, &mut rng).is_ok(),
                "ed25519 verify_batch rejected valid batch"
            );
            if let Some((_, sig, _)) = owned.first_mut() {
                let mut bad = sig.to_bytes();
                bad[0] ^= 1;
                *sig = crown::ed25519::Ed25519Signature::from_bytes(bad);
                let bad_refs: Vec<_> = owned.iter().map(|(pk, sig, m)| (pk, sig, *m)).collect();
                assert!(
                    crown::ed25519::verify_batch(&bad_refs, &mut rng).is_err(),
                    "ed25519 verify_batch accepted corrupted batch"
                );
            }
            let raw_owned: Vec<_> = raw_batch
                .iter()
                .take(8)
                .map(|(pk, sig, m)| {
                    (
                        crown::ed25519::Ed25519PublicKey::from_bytes(common::fixed(pk)),
                        crown::ed25519::Ed25519Signature::from_bytes(common::fixed(sig)),
                        m.as_slice(),
                    )
                })
                .collect();
            let raw_refs: Vec<_> = raw_owned.iter().map(|(pk, sig, m)| (pk, sig, *m)).collect();
            let _ = crown::ed25519::verify_batch(&raw_refs, &mut rng);
        }
        Action::Ed448 {
            sk,
            msg,
            ctx,
            flip,
            fuzzed_pk,
            fuzzed_sig,
        } => {
            let sk = crown::ed448::Ed448PrivateKey::from_bytes(common::fixed(&sk));
            let public = sk.public_key();
            let ctx = &ctx[..ctx.len().min(255)];
            let sig = sk.sign(&msg, ctx).unwrap();
            assert!(
                public.verify(&msg, ctx, &sig).is_ok(),
                "ed448 verify rejected its own signature"
            );
            assert!(
                public.verify_strict(&msg, ctx, &sig).is_ok(),
                "ed448 verify_strict rejected its own signature"
            );
            let mut bad = sig.to_bytes();
            bad[(flip % 114) as usize] ^= 1;
            let bad = crown::ed448::Ed448Signature::from_bytes(bad);
            assert!(
                public.verify_strict(&msg, ctx, &bad).is_err(),
                "ed448 verify_strict accepted a mutated signature"
            );
            let pre = crown::ed448::prehash(&msg);
            let sig_ph = sk.sign_ph(&pre, ctx).unwrap();
            assert!(
                public.verify_ph(&pre, ctx, &sig_ph).is_ok(),
                "ed448ph verify rejected its own signature"
            );
            assert!(
                public.verify_ph_strict(&pre, ctx, &sig_ph).is_ok(),
                "ed448ph verify_strict rejected its own signature"
            );
            let atk_pk = crown::ed448::Ed448PublicKey::from_bytes(common::fixed(&fuzzed_pk));
            let atk_sig = crown::ed448::Ed448Signature::from_bytes(common::fixed(&fuzzed_sig));
            let _ = atk_pk.verify(&msg, ctx, &atk_sig);
            let _ = atk_pk.verify_strict(&msg, ctx, &atk_sig);
        }
        Action::Ed448Batch {
            entries,
            seed,
            raw_batch,
        } => {
            let mut rng = DetRng::new(seed);
            let mut owned = Vec::new();
            for (sk_bytes, msg, ctx) in entries.iter().take(6) {
                let sk = crown::ed448::Ed448PrivateKey::from_bytes(common::fixed(sk_bytes));
                let pk = sk.public_key();
                let ctx = &ctx[..ctx.len().min(255)];
                let sig = sk.sign(msg, ctx).unwrap();
                owned.push((pk, sig, msg.as_slice(), ctx));
            }
            let refs: Vec<_> = owned
                .iter()
                .map(|(pk, sig, m, c)| (pk, sig, *m, *c))
                .collect();
            assert!(
                crown::ed448::verify_batch(&refs, &mut rng).is_ok(),
                "ed448 verify_batch rejected valid batch"
            );
            if let Some((_, sig, _, _)) = owned.first_mut() {
                let mut bad = sig.to_bytes();
                bad[0] ^= 1;
                *sig = crown::ed448::Ed448Signature::from_bytes(bad);
                let bad_refs: Vec<_> = owned
                    .iter()
                    .map(|(pk, sig, m, c)| (pk, sig, *m, *c))
                    .collect();
                assert!(
                    crown::ed448::verify_batch(&bad_refs, &mut rng).is_err(),
                    "ed448 verify_batch accepted corrupted batch"
                );
            }
            let raw_owned: Vec<_> = raw_batch
                .iter()
                .take(6)
                .map(|item| {
                    (
                        crown::ed448::Ed448PublicKey::from_bytes(common::fixed(&item.pk)),
                        crown::ed448::Ed448Signature::from_bytes(common::fixed(&item.sig)),
                        item.msg.as_slice(),
                        &item.ctx[..item.ctx.len().min(255)],
                    )
                })
                .collect();
            let raw_refs: Vec<_> = raw_owned
                .iter()
                .map(|(pk, sig, m, c)| (pk, sig, *m, *c))
                .collect();
            let _ = crown::ed448::verify_batch(&raw_refs, &mut rng);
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
            // SM2 public-key encryption roundtrip (DER & raw, GB/T 32918.4 / sm2::crypt).
            let pt = &msg[..msg.len().min(512)];
            if !pt.is_empty() {
                if let Ok(ct) = pub_key.encrypt(pt, &mut rng) {
                    assert_eq!(sk.decrypt(&ct).unwrap(), pt, "sm2 DER crypt mismatch");
                }
                if let Ok(raw_ct) = pub_key.encrypt_raw(pt, &mut rng) {
                    assert_eq!(
                        sk.decrypt_raw(&raw_ct).unwrap(),
                        pt,
                        "sm2 raw crypt mismatch"
                    );
                }
            }
        }
        Action::Sm2CryptFuzzed { d, ct } => {
            let d_bytes = &d[..d.len().min(32)];
            if let Ok(sk) = crown::sm2::Sm2PrivateKey::from_bytes(d_bytes) {
                let ct = &ct[..ct.len().min(4096)];
                let _ = sk.decrypt(ct);
                let _ = sk.decrypt_raw(ct);
            }
        }
        Action::Sm2Kap {
            seed_a,
            seed_b,
            id_a,
            id_b,
            klen,
            peer_static,
            peer_eph,
            peer_tag,
        } => {
            let mut rng_a = DetRng::new(seed_a);
            let mut rng_b = DetRng::new(seed_b);
            let Ok(a_static) = crown::sm2::Sm2PrivateKey::generate(&mut rng_a) else {
                return;
            };
            let Ok(a_eph) = crown::sm2::Sm2PrivateKey::generate(&mut rng_a) else {
                return;
            };
            let Ok(b_static) = crown::sm2::Sm2PrivateKey::generate(&mut rng_b) else {
                return;
            };
            let Ok(b_eph) = crown::sm2::Sm2PrivateKey::generate(&mut rng_b) else {
                return;
            };
            let a_static_pub = a_static.public_key();
            let a_eph_pub = a_eph.public_key();
            let b_static_pub = b_static.public_key();
            let b_eph_pub = b_eph.public_key();
            let klen = (klen as usize % 64) + 1;
            let id_a = &id_a[..id_a.len().min(64)];
            let id_b = &id_b[..id_b.len().min(64)];

            if let Ok(resp) = crown::sm2::kap::key_agree(
                &crown::sm2::kap::KapInput {
                    is_initiator: false,
                    static_key: &b_static,
                    ephemeral_key: &b_eph,
                    peer_static_key: &a_static_pub,
                    peer_ephemeral_key: &a_eph_pub,
                    id: id_b,
                    peer_id: id_a,
                },
                klen,
                None,
            ) {
                if let Ok(init) = crown::sm2::kap::key_agree(
                    &crown::sm2::kap::KapInput {
                        is_initiator: true,
                        static_key: &a_static,
                        ephemeral_key: &a_eph,
                        peer_static_key: &b_static_pub,
                        peer_ephemeral_key: &b_eph_pub,
                        id: id_a,
                        peer_id: id_b,
                    },
                    klen,
                    Some(resp.tag()),
                ) {
                    assert_eq!(init.key(), resp.key(), "sm2 kap key mismatch");
                    let resp_confirm = crown::sm2::kap::key_agree(
                        &crown::sm2::kap::KapInput {
                            is_initiator: false,
                            static_key: &b_static,
                            ephemeral_key: &b_eph,
                            peer_static_key: &a_static_pub,
                            peer_ephemeral_key: &a_eph_pub,
                            id: id_b,
                            peer_id: id_a,
                        },
                        klen,
                        Some(init.tag()),
                    )
                    .unwrap();
                    assert_eq!(resp_confirm.key(), init.key());
                }
            }
            if let (Ok(ps), Ok(pe)) = (
                crown::sm2::Sm2PublicKey::from_sec1_bytes(&peer_static),
                crown::sm2::Sm2PublicKey::from_sec1_bytes(&peer_eph),
            ) {
                let _ = crown::sm2::kap::key_agree(
                    &crown::sm2::kap::KapInput {
                        is_initiator: true,
                        static_key: &a_static,
                        ephemeral_key: &a_eph,
                        peer_static_key: &ps,
                        peer_ephemeral_key: &pe,
                        id: id_a,
                        peer_id: id_b,
                    },
                    klen,
                    if peer_tag.is_empty() {
                        None
                    } else {
                        Some(&peer_tag)
                    },
                );
            }
        }
        Action::Hpke {
            kem,
            kdf,
            aead,
            ikm_r,
            ikm_e,
            info,
            aad,
            pt,
            exp_ctx,
            enc_fuzz,
            ct_fuzz,
        } => {
            let kem = match kem % 4 {
                0 => crown::hpke::KemId::DhkemP256HkdfSha256,
                1 => crown::hpke::KemId::DhkemP384HkdfSha384,
                2 => crown::hpke::KemId::DhkemP521HkdfSha512,
                _ => crown::hpke::KemId::DhkemX25519HkdfSha256,
            };
            let kdf = match kdf % 3 {
                0 => crown::hpke::KdfId::HkdfSha256,
                1 => crown::hpke::KdfId::HkdfSha384,
                _ => crown::hpke::KdfId::HkdfSha512,
            };
            let aead = match aead % 3 {
                0 => crown::hpke::AeadId::Aes128Gcm,
                1 => crown::hpke::AeadId::Aes256Gcm,
                _ => crown::hpke::AeadId::ChaCha20Poly1305,
            };
            let suite = crown::hpke::HpkeSuite::new(kem, kdf, aead);
            let ikm_r_arr: [u8; 66] = common::fixed(&ikm_r);
            let ikm_e_arr: [u8; 66] = common::fixed(&ikm_e);
            let info = &info[..info.len().min(256)];
            let aad = &aad[..aad.len().min(256)];
            let pt = &pt[..pt.len().min(512)];
            let exp_ctx = &exp_ctx[..exp_ctx.len().min(128)];

            let Ok((sk_r, pk_r)) = crown::hpke::derive_key_pair(kem, &ikm_r_arr[..kem.n_sk()])
            else {
                return;
            };
            if let Ok((enc, mut sender)) = crown::hpke::setup_base_sender_deterministic(
                suite,
                pk_r.as_bytes(),
                info,
                &ikm_e_arr[..kem.n_sk()],
            ) {
                let mut receiver =
                    crown::hpke::setup_base_receiver(suite, &enc, sk_r.as_bytes(), info).unwrap();
                let ct = sender.seal(aad, pt).unwrap();
                let opened = receiver.open(aad, &ct).unwrap();
                assert_eq!(opened, pt, "hpke roundtrip mismatch");
                let s_exp = sender.export(exp_ctx, 32).unwrap();
                let r_exp = receiver.export(exp_ctx, 32).unwrap();
                assert_eq!(s_exp, r_exp, "hpke exporter mismatch");
            }
            // Fuzz receiver decapsulation + decryption with untrusted inputs.
            let _ = crown::hpke::open(
                suite,
                &enc_fuzz[..enc_fuzz.len().min(256)],
                sk_r.as_bytes(),
                info,
                aad,
                &ct_fuzz[..ct_fuzz.len().min(1024)],
            );
        }
    }
});
