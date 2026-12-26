use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;

use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
use crown::ml_kem::{MlKemPrivateKey, MlKemVariant};
use crown::slh_dsa::{SlhDsaPrivateKey, SlhDsaVariant};

fn bench_ml_kem_all(c: &mut Criterion) {
    let seed = [0x42u8; 64];
    let m = [0x24u8; 32];

    for (name, variant) in [
        ("ml_kem_512", MlKemVariant::MlKem512),
        ("ml_kem_1024", MlKemVariant::MlKem1024),
    ] {
        let mut group = c.benchmark_group(name);
        group.throughput(Throughput::Elements(1));

        let sk = MlKemPrivateKey::from_seed(variant, &seed).unwrap();
        let pk = sk.public_key();
        let (ct, ss) = pk.encapsulate_deterministic(&m).unwrap();

        group.bench_function("keygen", |b| {
            b.iter(|| {
                black_box(MlKemPrivateKey::from_seed(black_box(variant), black_box(&seed)).unwrap())
            })
        });
        group.bench_function("encapsulate", |b| {
            b.iter(|| {
                black_box(
                    black_box(&pk)
                        .encapsulate_deterministic(black_box(&m))
                        .unwrap(),
                )
            })
        });
        group.bench_function("decapsulate", |b| {
            b.iter(|| black_box(black_box(&sk).decapsulate(black_box(&ct)).unwrap()))
        });
        assert_eq!(ss, sk.decapsulate(&ct).unwrap());
        group.finish();
    }
}

fn bench_ml_kem768_rustcrypto(c: &mut Criterion) {
    use kem::Decapsulate;
    // `ml_kem` is the rustcrypto crate.
    use ml_kem::{EncapsulateDeterministic, KemCore, MlKem768, B32};

    let d = B32::from([0x42u8; 32]);
    let z = B32::from([0x7eu8; 32]);
    let m = B32::from([0x24u8; 32]);

    let mut group = c.benchmark_group("ml_kem_768");
    group.throughput(Throughput::Elements(1));

    let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
    let (ct, ss) = ek.encapsulate_deterministic(&m).unwrap();
    assert_eq!(ss.as_slice(), dk.decapsulate(&ct).unwrap().as_slice());

    group.bench_function("rustcrypto_keygen", |b| {
        b.iter(|| {
            black_box(MlKem768::generate_deterministic(
                black_box(&d),
                black_box(&z),
            ))
        })
    });
    group.bench_function("rustcrypto_encapsulate", |b| {
        b.iter(|| black_box(ek.encapsulate_deterministic(black_box(&m)).unwrap()))
    });
    group.bench_function("rustcrypto_decapsulate", |b| {
        b.iter(|| black_box(dk.decapsulate(black_box(&ct)).unwrap()))
    });

    group.finish();
}

fn bench_ml_dsa_all(c: &mut Criterion) {
    let seed = [0x42u8; 32];
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);

    for (name, variant) in [
        ("ml_dsa_44", MlDsaVariant::MlDsa44),
        ("ml_dsa_87", MlDsaVariant::MlDsa87),
    ] {
        let mut group = c.benchmark_group(name);
        group.throughput(Throughput::Elements(1));

        let sk = MlDsaPrivateKey::from_seed(variant, &seed).unwrap();
        let pk = sk.public_key();
        let sig = sk.sign(&msg, &[], None).unwrap();

        group.bench_function("keygen", |b| {
            b.iter(|| {
                black_box(MlDsaPrivateKey::from_seed(black_box(variant), black_box(&seed)).unwrap())
            })
        });
        group.bench_function("sign", |b| {
            b.iter(|| black_box(black_box(&sk).sign(&msg, &[], None).unwrap()))
        });
        group.bench_function("verify", |b| {
            b.iter(|| black_box(black_box(&pk).verify(&msg, &[], black_box(&sig)).unwrap()))
        });
        pk.verify(&msg, &[], &sig).unwrap();
        group.finish();
    }
}

fn bench_slh_dsa_more(c: &mut Criterion) {
    let seed = vec![0x42u8; 48]; // 3 * n for n = 16
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);

    for (name, variant) in [
        ("slh_dsa_sha2_128f", SlhDsaVariant::Sha2_128f),
        ("slh_dsa_shake_128s", SlhDsaVariant::Shake_128s),
    ] {
        let mut group = c.benchmark_group(name);
        group.throughput(Throughput::Elements(1));

        let sk = SlhDsaPrivateKey::from_seed(variant, &seed).unwrap();
        let pk = sk.public_key();
        let sig = sk.sign(&msg, &[], false).unwrap();

        group.bench_function("keygen", |b| {
            b.iter(|| {
                black_box(
                    SlhDsaPrivateKey::from_seed(black_box(variant), black_box(&seed)).unwrap(),
                )
            })
        });
        group.bench_function("sign", |b| {
            b.iter(|| black_box(black_box(&sk).sign(&msg, &[], false).unwrap()))
        });
        group.bench_function("verify", |b| {
            b.iter(|| {
                black_box(
                    black_box(&pk)
                        .verify(&msg, &[], black_box(&sig), false)
                        .unwrap(),
                )
            })
        });
        pk.verify(&msg, &[], &sig, false).unwrap();
        group.finish();
    }
}

criterion_group!(
    benches,
    bench_ml_kem_all,
    bench_ml_kem768_rustcrypto,
    bench_ml_dsa_all,
    bench_slh_dsa_more
);
criterion_main!(benches);
