use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;

use crown::ed25519::Ed25519PrivateKey;
use crown::x25519::{X25519PrivateKey, X25519PublicKey};

fn bench_ed25519(c: &mut Criterion) {
    let mut secret = [0u8; 32];
    rand::fill(&mut secret);
    let crown_sk = Ed25519PrivateKey::from_bytes(secret);
    let public = crown_sk.public_key();
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);
    let sig = crown_sk.sign(&msg);

    let mut group = c.benchmark_group("ed25519");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_public_from_secret", |b| {
        b.iter(|| black_box(black_box(&crown_sk).public_key()))
    });
    group.bench_function("crown_sign", |b| {
        b.iter(|| black_box(black_box(&crown_sk).sign(black_box(&msg))))
    });
    group.bench_function("crown_verify", |b| {
        b.iter(|| black_box(black_box(&public).verify(&msg, black_box(&sig)).unwrap()))
    });

    use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
    let sk = SigningKey::from_bytes(&secret);
    let dalek_sig = sk.sign(&msg);
    let vk = VerifyingKey::from(&sk);

    group.bench_function("rustcrypto_public_from_secret", |b| {
        b.iter(|| black_box(VerifyingKey::from(black_box(&sk))))
    });
    group.bench_function("rustcrypto_sign", |b| {
        b.iter(|| black_box(sk.sign(black_box(&msg))))
    });
    group.bench_function("rustcrypto_verify", |b| {
        b.iter(|| black_box(vk.verify(black_box(&msg), &dalek_sig).is_ok()))
    });

    group.finish();
}

fn bench_x25519(c: &mut Criterion) {
    let mut private = [0u8; 32];
    rand::fill(&mut private);
    let crown_sk = X25519PrivateKey::from_bytes(private);
    let _public = crown_sk.public_key();
    let mut peer = [0u8; 32];
    rand::fill(&mut peer);
    let crown_peer = X25519PublicKey::from_bytes(peer);

    let mut group = c.benchmark_group("x25519");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_public_from_private", |b| {
        b.iter(|| black_box(black_box(&crown_sk).public_key()))
    });
    group.bench_function("crown_x25519", |b| {
        b.iter(|| black_box(black_box(&crown_sk).diffie_hellman(black_box(&crown_peer))))
    });

    use x25519_dalek::x25519;
    group.bench_function("rustcrypto_public_from_private", |b| {
        b.iter(|| black_box(x25519(black_box(private), [9u8; 32])))
    });
    group.bench_function("rustcrypto_x25519", |b| {
        b.iter(|| black_box(x25519(black_box(private), black_box(peer))))
    });

    group.finish();
}

criterion_group!(benches, bench_ed25519, bench_x25519);
criterion_main!(benches);
