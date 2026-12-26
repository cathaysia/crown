use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;

struct BenchRng;

impl crown::rng::CryptoRng for BenchRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> crown::error::CryptoResult<()> {
        rand::fill(out);
        Ok(())
    }
}

#[cfg(feature = "legacy")]
fn bench_dsa(c: &mut Criterion) {
    use crown::dsa::{DsaParams, DsaPrivateKey};
    use crown::ecdsa::DigestId;

    let params = DsaParams::dsa_2048_256();
    let key = DsaPrivateKey::generate(params.clone(), &mut BenchRng).unwrap();
    let pub_key = key.public_key();
    let msg: [u8; 32] = core::array::from_fn(|i| i as u8);

    let sig = key.sign(DigestId::Sha256, &msg, &mut BenchRng).unwrap();
    pub_key.verify(DigestId::Sha256, &msg, &sig).unwrap();

    let mut group = c.benchmark_group("dsa_2048_256");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_keygen", |b| {
        b.iter(|| {
            black_box(DsaPrivateKey::generate(black_box(params.clone()), &mut BenchRng).unwrap())
        })
    });
    group.bench_function("crown_sign", |b| {
        b.iter(|| {
            black_box(
                black_box(&key)
                    .sign(DigestId::Sha256, &msg, &mut BenchRng)
                    .unwrap(),
            )
        })
    });
    group.bench_function("crown_verify", |b| {
        b.iter(|| {
            black_box(
                black_box(&pub_key)
                    .verify(DigestId::Sha256, &msg, black_box(&sig))
                    .unwrap(),
            )
        })
    });

    group.finish();
}

fn bench_dh(c: &mut Criterion) {
    use crown::dh::{DhParams, DhPrivateKey};

    let params = DhParams::modp2048();
    let sk = DhPrivateKey::generate(params.clone(), &mut BenchRng).unwrap();
    let peer_pub = DhPrivateKey::generate(params.clone(), &mut BenchRng)
        .unwrap()
        .public_key();

    let mut group = c.benchmark_group("dh_modp2048");
    group.throughput(Throughput::Elements(1));

    group.bench_function("crown_generate", |b| {
        b.iter(|| {
            black_box(DhPrivateKey::generate(black_box(params.clone()), &mut BenchRng).unwrap())
        })
    });
    group.bench_function("crown_agree", |b| {
        b.iter(|| black_box(black_box(&sk).diffie_hellman(&peer_pub).unwrap()))
    });

    group.finish();
}

#[cfg(feature = "legacy")]
criterion_group!(benches, bench_dsa, bench_dh);
#[cfg(not(feature = "legacy"))]
criterion_group!(benches, bench_dh);
criterion_main!(benches);
