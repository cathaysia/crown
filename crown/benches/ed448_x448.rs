use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;

use crown::ed448::Ed448PrivateKey;
use crown::x448::X448PrivateKey;

fn bench_x448(c: &mut Criterion) {
    let mut priv_bytes = [0u8; 56];
    rand::fill(&mut priv_bytes);
    let sk = X448PrivateKey::from_bytes(priv_bytes);
    let peer_pub = sk.public_key();

    let mut group = c.benchmark_group("x448");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_public_from_private", |b| {
        b.iter(|| black_box(black_box(&sk).public_key()))
    });
    group.bench_function("crown_agree", |b| {
        b.iter(|| black_box(black_box(&sk).diffie_hellman(&peer_pub).unwrap()))
    });

    group.finish();
}

fn bench_ed448(c: &mut Criterion) {
    let mut seed = [0u8; 57];
    rand::fill(&mut seed);
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);

    let sk = Ed448PrivateKey::from_bytes(seed);
    let public = sk.public_key();
    let sig = sk.sign(&msg, &[]).unwrap();
    public.verify(&msg, &[], &sig).unwrap();

    let mut group = c.benchmark_group("ed448");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_public_from_secret", |b| {
        b.iter(|| black_box(black_box(&sk).public_key()))
    });
    group.bench_function("crown_sign", |b| {
        b.iter(|| black_box(black_box(&sk).sign(&msg, &[]).unwrap()))
    });
    group.bench_function("crown_verify", |b| {
        b.iter(|| black_box(black_box(&public).verify(&msg, &[], &sig).unwrap()))
    });
    group.bench_function("crown_sign_ph", |b| {
        let prehash = crown::ed448::prehash(&msg);
        b.iter(|| black_box(black_box(&sk).sign_ph(&prehash, &[]).unwrap()))
    });
    group.bench_function("crown_verify_ph", |b| {
        let prehash = crown::ed448::prehash(&msg);
        let sig_ph = sk.sign_ph(&prehash, &[]).unwrap();
        b.iter(|| {
            black_box(
                black_box(&public)
                    .verify_ph(&prehash, &[], &sig_ph)
                    .unwrap(),
            )
        })
    });

    group.finish();
}

criterion_group!(benches, bench_x448, bench_ed448);
criterion_main!(benches);
