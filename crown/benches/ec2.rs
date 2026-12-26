use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;

use crown::ecdh::EcdhPrivateKey;
use crown::ecdsa::{CurveId, DigestId, EcdsaPrivateKey};
use crown::error::CryptoResult;
use crown::internal::bn::Bn;
use crown::internal::ec::{self, field_bytes};

struct BenchRng;

impl crown::rng::CryptoRng for BenchRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        rand::fill(out);
        Ok(())
    }
}

/// Random scalar below 2^(bits-1) so it comfortably fits the group order.
fn rand_scalar(bytes: usize, top_mask: u8) -> Bn {
    let mut b = vec![0u8; bytes];
    rand::fill(b.as_mut_slice());
    b[0] &= top_mask;
    b[bytes - 1] |= 1;
    Bn::from_be_bytes(&b)
}

fn bench_p384(c: &mut Criterion) {
    let curve = ec::curve(CurveId::P384);
    let fb = field_bytes(&curve);
    let d = rand_scalar(fb, 0x7f);
    let d_bytes = d.to_be_bytes_padded(fb).unwrap();
    let msg: [u8; 48] = core::array::from_fn(|i| i as u8);

    let mut group = c.benchmark_group("p384");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_mul_base", |b| {
        b.iter(|| black_box(ec::mul_base(black_box(&curve), black_box(&d))))
    });
    group.bench_function("rustcrypto_public_from_secret", |b| {
        use p384::elliptic_curve::sec1::ToEncodedPoint;
        use p384::SecretKey;
        let secret = SecretKey::from_slice(&d_bytes).unwrap();
        b.iter(|| black_box(secret.public_key().to_encoded_point(false)))
    });

    let priv_key = EcdhPrivateKey::generate(CurveId::P384, &mut BenchRng).unwrap();
    let peer = EcdhPrivateKey::generate(CurveId::P384, &mut BenchRng)
        .unwrap()
        .public_key();
    let peer_sec1 = peer.to_sec1_bytes();
    group.bench_function("crown_ecdh", |b| {
        b.iter(|| black_box(black_box(&priv_key).diffie_hellman(&peer).unwrap()))
    });
    group.bench_function("rustcrypto_ecdh", |b| {
        use p384::ecdh::EphemeralSecret;
        use p384::elliptic_curve::rand_core::OsRng;
        use p384::PublicKey;
        let peer = PublicKey::from_sec1_bytes(&peer_sec1).unwrap();
        let secret = EphemeralSecret::random(&mut OsRng);
        b.iter(|| black_box(secret.diffie_hellman(&peer)))
    });

    let sk = EcdsaPrivateKey::from_bytes(CurveId::P384, &d_bytes).unwrap();
    let pk = sk.public_key();
    let crown_sig = sk.sign(DigestId::Sha384, &msg, &mut BenchRng).unwrap();
    let sig = crown_sig.to_fixed_bytes(CurveId::P384).unwrap();
    group.bench_function("crown_sign", |b| {
        b.iter(|| {
            black_box(
                black_box(&sk)
                    .sign(DigestId::Sha384, &msg, &mut BenchRng)
                    .unwrap(),
            )
        })
    });
    group.bench_function("crown_verify", |b| {
        b.iter(|| {
            black_box(
                black_box(&pk)
                    .verify(DigestId::Sha384, &msg, black_box(&crown_sig))
                    .unwrap(),
            )
        })
    });
    group.bench_function("rustcrypto_sign", |b| {
        use p384::ecdsa::signature::Signer;
        use p384::ecdsa::SigningKey;
        let sk = SigningKey::from_slice(&d_bytes).unwrap();
        b.iter(|| {
            let sig: p384::ecdsa::Signature = sk.sign(black_box(&msg));
            black_box(sig)
        })
    });
    group.bench_function("rustcrypto_verify", |b| {
        use p384::ecdsa::signature::Verifier;
        use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
        let sk = SigningKey::from_slice(&d_bytes).unwrap();
        let vk = VerifyingKey::from(&sk);
        let sig = Signature::from_slice(&sig).unwrap();
        b.iter(|| black_box(vk.verify(black_box(&msg), &sig).is_ok()))
    });

    group.finish();
}

fn bench_p521(c: &mut Criterion) {
    let curve = ec::curve(CurveId::P521);
    let fb = field_bytes(&curve);
    // 66 bytes = 528 bits; keep the scalar below 2^521.
    let d = rand_scalar(fb, 0x01);
    let d_bytes = d.to_be_bytes_padded(fb).unwrap();
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);

    let mut group = c.benchmark_group("p521");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_mul_base", |b| {
        b.iter(|| black_box(ec::mul_base(black_box(&curve), black_box(&d))))
    });
    group.bench_function("rustcrypto_public_from_secret", |b| {
        use p521::elliptic_curve::sec1::ToEncodedPoint;
        use p521::SecretKey;
        let secret = SecretKey::from_slice(&d_bytes).unwrap();
        b.iter(|| black_box(secret.public_key().to_encoded_point(false)))
    });

    let priv_key = EcdhPrivateKey::generate(CurveId::P521, &mut BenchRng).unwrap();
    let peer = EcdhPrivateKey::generate(CurveId::P521, &mut BenchRng)
        .unwrap()
        .public_key();
    let peer_sec1 = peer.to_sec1_bytes();
    group.bench_function("crown_ecdh", |b| {
        b.iter(|| black_box(black_box(&priv_key).diffie_hellman(&peer).unwrap()))
    });
    group.bench_function("rustcrypto_ecdh", |b| {
        use p521::ecdh::EphemeralSecret;
        use p521::elliptic_curve::rand_core::OsRng;
        use p521::PublicKey;
        let peer = PublicKey::from_sec1_bytes(&peer_sec1).unwrap();
        let secret = EphemeralSecret::random(&mut OsRng);
        b.iter(|| black_box(secret.diffie_hellman(&peer)))
    });

    let sk = EcdsaPrivateKey::from_bytes(CurveId::P521, &d_bytes).unwrap();
    let pk = sk.public_key();
    let crown_sig = sk.sign(DigestId::Sha512, &msg, &mut BenchRng).unwrap();
    let sig = crown_sig.to_fixed_bytes(CurveId::P521).unwrap();
    group.bench_function("crown_sign", |b| {
        b.iter(|| {
            black_box(
                black_box(&sk)
                    .sign(DigestId::Sha512, &msg, &mut BenchRng)
                    .unwrap(),
            )
        })
    });
    group.bench_function("crown_verify", |b| {
        b.iter(|| {
            black_box(
                black_box(&pk)
                    .verify(DigestId::Sha512, &msg, black_box(&crown_sig))
                    .unwrap(),
            )
        })
    });
    group.bench_function("rustcrypto_sign", |b| {
        use p521::ecdsa::signature::Signer;
        use p521::ecdsa::SigningKey;
        let sk = SigningKey::from_slice(&d_bytes).unwrap();
        b.iter(|| {
            let sig: p521::ecdsa::Signature = sk.sign(black_box(&msg));
            black_box(sig)
        })
    });
    group.bench_function("rustcrypto_verify", |b| {
        use p521::ecdsa::signature::Verifier;
        use p521::ecdsa::{Signature, SigningKey, VerifyingKey};
        let sk = SigningKey::from_slice(&d_bytes).unwrap();
        let vk = VerifyingKey::from(&sk);
        let sig = Signature::from_slice(&sig).unwrap();
        b.iter(|| black_box(vk.verify(black_box(&msg), &sig).is_ok()))
    });

    group.finish();
}

criterion_group!(benches, bench_p384, bench_p521);
criterion_main!(benches);
