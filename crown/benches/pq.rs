use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;

use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
use crown::ml_kem::{MlKemPrivateKey, MlKemVariant};
use crown::slh_dsa::{SlhDsaPrivateKey, SlhDsaVariant};

fn bench_ml_kem(c: &mut Criterion) {
    let seed = [0x42u8; 64];
    let m = [0x24u8; 32];

    let mut group = c.benchmark_group("ml_kem_768");
    group.throughput(Throughput::Elements(1));

    let sk = MlKemPrivateKey::from_seed(MlKemVariant::MlKem768, &seed).unwrap();
    let pk = sk.public_key();
    let (ct, ss) = pk.encapsulate_deterministic(&m).unwrap();

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(MlKemPrivateKey::from_seed(MlKemVariant::MlKem768, black_box(&seed)).unwrap())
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
    let ss2 = sk.decapsulate(&ct).unwrap();
    assert_eq!(ss, ss2);
    group.finish();
}

fn bench_ml_dsa(c: &mut Criterion) {
    let seed = [0x42u8; 32];
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);

    let mut group = c.benchmark_group("ml_dsa_65");
    group.throughput(Throughput::Elements(1));

    let sk = MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa65, &seed).unwrap();
    let pk = sk.public_key();
    let sig = sk.sign(&msg, &[], None).unwrap();

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa65, black_box(&seed)).unwrap())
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

fn bench_slh_dsa(c: &mut Criterion) {
    let seed = vec![0x42u8; 48]; // 3 * n for n = 16
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);

    let mut group = c.benchmark_group("slh_dsa_sha2_128s");
    group.throughput(Throughput::Elements(1));

    let sk = SlhDsaPrivateKey::from_seed(SlhDsaVariant::Sha2_128s, &seed).unwrap();
    let pk = sk.public_key();
    let sig = sk.sign(&msg, &[], false).unwrap();

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(
                SlhDsaPrivateKey::from_seed(SlhDsaVariant::Sha2_128s, black_box(&seed)).unwrap(),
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

criterion_group!(benches, bench_ml_kem, bench_ml_dsa, bench_slh_dsa);
criterion_main!(benches);
