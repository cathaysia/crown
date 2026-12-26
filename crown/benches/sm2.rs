use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;

use crown::sm2::Sm2PrivateKey;

struct BenchRng;

impl crown::rng::CryptoRng for BenchRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> crown::error::CryptoResult<()> {
        rand::fill(out);
        Ok(())
    }
}

fn bench_sm2(c: &mut Criterion) {
    let sk = Sm2PrivateKey::generate(&mut BenchRng).unwrap();
    let public = sk.public_key();
    let msg: [u8; 64] = core::array::from_fn(|i| i as u8);

    let sig = sk.sign_default_id(&msg, &mut BenchRng).unwrap();
    public.verify_default_id(&msg, &sig).unwrap();

    let mut group = c.benchmark_group("sm2");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_sign", |b| {
        b.iter(|| black_box(black_box(&sk).sign_default_id(&msg, &mut BenchRng).unwrap()))
    });
    group.bench_function("crown_verify", |b| {
        b.iter(|| {
            black_box(
                black_box(&public)
                    .verify_default_id(&msg, black_box(&sig))
                    .unwrap(),
            )
        })
    });

    group.finish();
}

criterion_group!(benches, bench_sm2);
criterion_main!(benches);
