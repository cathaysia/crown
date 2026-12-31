#![cfg(all(
    feature = "std",
    feature = "asymmetric",
    feature = "pqc",
    feature = "unstable"
))]
//! Constant-time Welch's t-test timing regression harness (dudect style).
//!
//! Implements Reparaz, Balasch, and Verbauwhede's *dudect* statistical timing
//! methodology (DATE 2017): online Welford mean/variance accumulation,
//! upper-tail percentile cropping to reject OS-interrupt / scheduler spikes,
//! paired randomized class interleaving to cancel CPU frequency/thermal drift,
//! and Welch's unequal-variance t-test against the standard `|t| < 4.5`
//! threshold.
//!
//! ## Running the suite
//!
//! Fast self-tests and fixture smoke tests run in normal `cargo test`:
//!
//! ```text
//! cargo test -p crown --test ct_timing
//! ```
//!
//! Deep statistical timing regression tests MUST be run in `--release` mode
//! (debug builds lack optimization and inflate instruction-level noise):
//!
//! ```text
//! cargo test --release -p crown --test ct_timing -- --ignored --nocapture
//! ```

use std::hint::black_box;
use std::time::Instant;

use crown::aead::gcm::Gcm;
use crown::aead::Aead;
use crown::core::Update;
use crown::ecdsa::{CurveId, EcdsaPrivateKey, EcdsaSignature};
use crown::ed25519::{self, Ed25519PrivateKey, Ed25519Signature};
use crown::envelope::EvpHash;
use crown::error::{CryptoError, CryptoResult};
use crown::hazmat::block::aes::Aes;
use crown::hazmat::block::BlockCipher;
use crown::hazmat::mac::gmac::Gmac;
use crown::internal::bn::Bn;
use crown::mac::Mac;
use crown::ml_kem::{MlKemPrivateKey, MlKemVariant, SharedSecret};
use crown::rng::CryptoRng;
use crown::rsa::{der, RsaPrivateKey};
use crown::sm2::{Sm2PrivateKey, Sm2Signature};

/// Standard dudect statistical rejection threshold (`p < 10^-5`).
const T_THRESHOLD: f64 = 4.5;

/// Upper-tail percentile thresholds used for dudect outlier cropping.
/// Keeping the fastest 99%, 95%, 90%, 80%, and 70% of pooled timings discards OS
/// preemption / interrupt spikes while preserving tail-only branch/cache leaks.
const CROP_PERCENTILES: [f64; 5] = [0.99, 0.95, 0.90, 0.80, 0.70];

/// Minimum retained samples per class required for an accumulator to
/// contribute to `max_abs_t`.
const MIN_SAMPLES_PER_CLASS: u64 = 30;

#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

impl CryptoRng for SplitMix64 {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        self.fill_bytes(out);
        Ok(())
    }
}

/// Deterministic fixed-byte RNG for feeding pre-generated nonce bytes without
/// measuring PRNG work inside the timed region.
struct FixedBytesRng {
    bytes: [u8; 32],
    offset: usize,
}

impl FixedBytesRng {
    fn new(bytes: [u8; 32]) -> Self {
        Self { bytes, offset: 0 }
    }
}

impl CryptoRng for FixedBytesRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        for b in out.iter_mut() {
            *b = self.bytes[self.offset % self.bytes.len()];
            self.offset += 1;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct WelchStats {
    n: [u64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl WelchStats {
    fn new() -> Self {
        Self::default()
    }

    /// Incorporate one timing observation `value` belonging to `class` (`0` or `1`).
    fn push(&mut self, class: usize, value: f64) {
        debug_assert!(class < 2);
        self.n[class] += 1;
        let n = self.n[class] as f64;
        let delta = value - self.mean[class];
        self.mean[class] += delta / n;
        let delta2 = value - self.mean[class];
        self.m2[class] += delta * delta2;
    }

    fn count(&self, class: usize) -> u64 {
        self.n[class]
    }

    fn mean(&self, class: usize) -> f64 {
        self.mean[class]
    }

    fn variance(&self, class: usize) -> f64 {
        if self.n[class] < 2 {
            0.0
        } else {
            self.m2[class] / (self.n[class] - 1) as f64
        }
    }

    /// Welch's two-sample unequal-variance t-statistic:
    /// `(mean_0 - mean_1) / sqrt(var_0 / n_0 + var_1 / n_1)`.
    fn t_value(&self) -> f64 {
        if self.n[0] < 2 || self.n[1] < 2 {
            return 0.0;
        }
        let diff = self.mean[0] - self.mean[1];
        let denom =
            (self.variance(0) / self.n[0] as f64 + self.variance(1) / self.n[1] as f64).sqrt();
        if denom == 0.0 || !denom.is_finite() {
            return if diff == 0.0 {
                0.0
            } else {
                diff.signum() * f64::INFINITY
            };
        }
        diff / denom
    }

    fn abs_t(&self) -> f64 {
        self.t_value().abs()
    }
}

#[derive(Debug)]
struct DudectReport {
    uncropped: WelchStats,
    cropped: Vec<(f64, WelchStats)>,
}

impl DudectReport {
    /// Largest `|t|` across the uncropped accumulator and all cropped percentile
    /// thresholds that retained at least `MIN_SAMPLES_PER_CLASS` samples in both
    /// classes (matching dudect's `max_t` over uncropped + cropped accumulators).
    fn max_abs_t(&self) -> f64 {
        core::iter::once(&self.uncropped)
            .chain(self.cropped.iter().map(|(_, s)| s))
            .filter(|s| s.count(0) >= MIN_SAMPLES_PER_CLASS && s.count(1) >= MIN_SAMPLES_PER_CLASS)
            .map(WelchStats::abs_t)
            .reduce(f64::max)
            .expect("no accumulator retained MIN_SAMPLES_PER_CLASS in both classes")
    }

    fn print_summary(&self, name: &str) {
        eprintln!(
            "[{name}] uncropped: t={:+.3} (n0={}, mean0={:.1}ns, n1={}, mean1={:.1}ns)",
            self.uncropped.t_value(),
            self.uncropped.count(0),
            self.uncropped.mean(0),
            self.uncropped.count(1),
            self.uncropped.mean(1),
        );
        for (pct, stats) in &self.cropped {
            eprintln!(
                "  p{:02}: t={:+.3} (n0={}, mean0={:.1}ns, n1={}, mean1={:.1}ns)",
                (*pct * 100.0) as u32,
                stats.t_value(),
                stats.count(0),
                stats.mean(0),
                stats.count(1),
                stats.mean(1),
            );
        }
    }
}

/// Compute uncropped and percentile-cropped `WelchStats` from raw `(class, ns)`
/// measurements.
fn evaluate_samples(samples: &[(u8, f64)], percentiles: &[f64]) -> DudectReport {
    let mut uncropped = WelchStats::new();
    let mut pooled: Vec<f64> = Vec::with_capacity(samples.len());
    for &(class, value) in samples {
        uncropped.push(class as usize, value);
        pooled.push(value);
    }
    pooled.sort_by(|a, b| a.total_cmp(b));

    let thresholds: Vec<(f64, f64)> = percentiles
        .iter()
        .map(|&p| {
            let idx = (((pooled.len().saturating_sub(1)) as f64) * p).floor() as usize;
            let cutoff = pooled.get(idx).copied().unwrap_or(f64::INFINITY);
            (p, cutoff)
        })
        .collect();

    let mut cropped: Vec<(f64, WelchStats)> = thresholds
        .iter()
        .map(|&(p, _)| (p, WelchStats::new()))
        .collect();

    for &(class, value) in samples {
        for (i, &(_, cutoff)) in thresholds.iter().enumerate() {
            if value <= cutoff {
                cropped[i].1.push(class as usize, value);
            }
        }
    }

    DudectReport { uncropped, cropped }
}

/// Measure `pairs` randomized `(class 0, class 1)` pairs after `warmup_pairs`
/// untimed warmup pairs. Each pair randomly chooses `(0 then 1)` or `(1 then 0)`
/// through a single shared closure `run(class, pair_idx)` so both classes
/// execute identical instructions at identical alignment while canceling
/// monotonic thermal/frequency drift.
fn collect_paired_timings<F>(
    warmup_pairs: usize,
    pairs: usize,
    seed: u64,
    mut run: F,
) -> DudectReport
where
    F: FnMut(usize, usize),
{
    for i in 0..warmup_pairs {
        run(0, i);
        run(1, i);
    }

    let mut rng = SplitMix64::new(seed);
    let mut samples = Vec::with_capacity(pairs * 2);

    for i in 0..pairs {
        let first = (rng.next_u64() & 1) as usize;
        let second = first ^ 1;

        let t0 = Instant::now();
        run(first, i);
        let d0 = t0.elapsed().as_nanos() as f64;

        let t1 = Instant::now();
        run(second, i);
        let d1 = t1.elapsed().as_nanos() as f64;

        samples.push((first as u8, d0));
        samples.push((second as u8, d1));
    }

    evaluate_samples(&samples, &CROP_PERCENTILES)
}

/// Direct `BlockCipher` wrapper that emits a fixed GHASH subkey `H`, isolating
/// `Gmac` / `GhashTable` GF(2^128) multiplication from AES block encryption.
#[derive(Clone, Copy)]
struct FixedHBlockCipher([u8; 16]);

impl BlockCipher for FixedHBlockCipher {
    fn block_size(&self) -> usize {
        16
    }

    fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != 16 {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        inout[..16].copy_from_slice(&self.0);
        Ok(())
    }

    fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != 16 {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        inout[..16].copy_from_slice(&self.0);
        Ok(())
    }
}

struct AesGcmCase {
    key: [u8; 16],
    nonce: [u8; 12],
    aad: [u8; 64],
    pt: Vec<u8>,
    bad_tag_idx: usize,
}

struct AesGcmFixture {
    classes: [Vec<AesGcmCase>; 2],
}

impl AesGcmFixture {
    fn new(pool: usize, payload_len: usize) -> Self {
        let mut rng = SplitMix64::new(0xae56_c001);
        let mut c0 = Vec::with_capacity(pool);
        let mut c1 = Vec::with_capacity(pool);
        for _ in 0..pool {
            c0.push(AesGcmCase {
                key: [0u8; 16],
                nonce: [0u8; 12],
                aad: [0u8; 64],
                pt: vec![0u8; payload_len],
                bad_tag_idx: 0,
            });
            let mut key = [0u8; 16];
            let mut nonce = [0u8; 12];
            let mut aad = [0u8; 64];
            let mut pt = vec![0u8; payload_len];
            rng.fill_bytes(&mut key);
            rng.fill_bytes(&mut nonce);
            rng.fill_bytes(&mut aad);
            rng.fill_bytes(&mut pt);
            c1.push(AesGcmCase {
                key,
                nonce,
                aad,
                pt,
                bad_tag_idx: 15,
            });
        }
        Self { classes: [c0, c1] }
    }

    /// Run seal + valid open + invalid-tag open (byte 0 vs byte 15 mismatch)
    /// for `class` (`0` = fixed all-zero inputs, `1` = random pool inputs),
    /// using symmetric pooled memory access patterns across both classes.
    /// Returns `(first_plaintext_byte, tampered_tag_rejected)`.
    fn exec_once(
        &self,
        class: usize,
        idx: usize,
        buf: &mut [u8],
        ct_copy: &mut [u8],
    ) -> (u8, bool) {
        let pool = &self.classes[class];
        let case = &pool[idx % pool.len()];

        let gcm = Aes::new(black_box(&case.key)).unwrap().to_gcm().unwrap();
        buf.copy_from_slice(black_box(&case.pt));
        let mut tag = gcm
            .seal_in_place_separate_tag(buf, black_box(&case.nonce), black_box(&case.aad))
            .unwrap();

        // Exercise valid open path.
        ct_copy.copy_from_slice(buf);
        gcm.open_in_place_separate_tag(ct_copy, &tag, &case.nonce, &case.aad)
            .unwrap();
        let ok_byte = ct_copy[0];

        // Exercise constant-time tag comparison on tampered tag (first vs last byte).
        tag[case.bad_tag_idx] ^= 0x01;
        let rejected = matches!(
            gcm.open_in_place_separate_tag(buf, &tag, &case.nonce, &case.aad),
            Err(CryptoError::AuthenticationFailed)
        );
        black_box((ok_byte, rejected))
    }
}

struct GhashCase {
    h: [u8; 16],
    data: Vec<u8>,
}

struct GhashFixture {
    iv: [u8; 12],
    classes: [Vec<GhashCase>; 2],
}

impl GhashFixture {
    fn new(pool: usize, data_len: usize) -> Self {
        let mut rng = SplitMix64::new(0x64a5_4002);
        let mut c0 = Vec::with_capacity(pool);
        let mut c1 = Vec::with_capacity(pool);
        for _ in 0..pool {
            c0.push(GhashCase {
                h: [0u8; 16],
                data: vec![0u8; data_len],
            });
            let mut h = [0u8; 16];
            let mut data = vec![0u8; data_len];
            rng.fill_bytes(&mut h);
            rng.fill_bytes(&mut data);
            c1.push(GhashCase { h, data });
        }
        Self {
            iv: [0x11u8; 12],
            classes: [c0, c1],
        }
    }

    fn exec_once(&self, class: usize, idx: usize) -> [u8; 16] {
        let pool = &self.classes[class];
        let case = &pool[idx % pool.len()];
        let mut mac = Gmac::new(FixedHBlockCipher(*black_box(&case.h)), &self.iv).unwrap();
        mac.update(black_box(&case.data));
        black_box(mac.finalize())
    }
}

struct Rsa1024CrtExpCase {
    base: Bn,
    exp: Bn,
}

/// Directly exercises the 1024-bit CRT half exponentiation `base^exp mod p`
/// (`Bn::mod_pow_odd_consttime`), contrasting a short exponent (16 bytes, two
/// limbs, so the 1024-bit view is leading-zero limbs) against a full 16-limb
/// exponent. A fixture that only varies Hamming weight inside a fixed limb
/// count misses a `limbs.len()` leak.
struct Rsa1024CrtExpFixture {
    p: Bn,
    classes: [Vec<Rsa1024CrtExpCase>; 2],
}

impl Rsa1024CrtExpFixture {
    fn new(pool: usize) -> Self {
        let der_bytes = include_bytes!("data/rsa2048_new_digests_pkcs8.der");
        let (_, _, _, p_bytes, _, _, _, _) = der::parse_pkcs8_rsa_private_key(der_bytes).unwrap();
        let p = Bn::from_be_bytes(&p_bytes);
        assert_eq!(p.bit_len(), 1024, "expected 1024-bit RSA-2048 CRT prime");

        let mut rng = SplitMix64::new(0x0204_8003);
        let mut c0 = Vec::with_capacity(pool);
        let mut c1 = Vec::with_capacity(pool);
        for _ in 0..pool {
            let mut base_bytes = [0u8; 128];
            rng.fill_bytes(&mut base_bytes);
            base_bytes[0] &= 0x3f; // strictly < p
            let base = Bn::from_be_bytes(&base_bytes);

            // Class 0: 16-byte exponent. Parsed, this is two limbs, not sixteen.
            let mut exp0_bytes = [0u8; 16];
            rng.fill_bytes(&mut exp0_bytes);
            exp0_bytes[0] |= 0x80;
            exp0_bytes[15] |= 1;

            let mut exp1_bytes = [0u8; 128];
            rng.fill_bytes(&mut exp1_bytes);
            exp1_bytes[0] = (exp1_bytes[0] & 0x3f) | 0x40; // < p, full 16 limbs
            exp1_bytes[127] |= 1;

            c0.push(Rsa1024CrtExpCase {
                base: base.clone(),
                exp: Bn::from_be_bytes(&exp0_bytes),
            });
            c1.push(Rsa1024CrtExpCase {
                base,
                exp: Bn::from_be_bytes(&exp1_bytes),
            });
        }

        Self {
            p,
            classes: [c0, c1],
        }
    }

    fn exec_once(&self, class: usize, idx: usize) -> Bn {
        let pool = &self.classes[class];
        let case = &pool[idx % pool.len()];
        black_box(
            black_box(&case.base)
                .mod_pow_odd_consttime(black_box(&case.exp), &self.p)
                .unwrap(),
        )
    }
}

struct Rsa2048OracleCase {
    pkcs1_ct: Vec<u8>,
    oaep_ct: Vec<u8>,
    /// Session key recovered on the valid class. The invalid class must leave
    /// the caller buffer untouched.
    session_key: Vec<u8>,
    oaep_msg: Vec<u8>,
    valid: bool,
}

/// RSA-2048 CRT decryption oracle: valid PKCS#1 v1.5 session-key padding and
/// valid OAEP versus invalid padding on both, sharing one key.
///
/// Session-key rejection returns `Ok` and leaves the fallback buffer
/// unchanged (implicit rejection). OAEP rejection returns `Err`.
struct Rsa2048Pkcs1OracleFixture {
    key: RsaPrivateKey,
    classes: [Vec<Rsa2048OracleCase>; 2],
}

impl Rsa2048Pkcs1OracleFixture {
    fn new(pool: usize) -> Self {
        let der_bytes = include_bytes!("data/rsa2048_new_digests_pkcs8.der");
        let (n, e, d, p, q, dp, dq, qinv) = der::parse_pkcs8_rsa_private_key(der_bytes).unwrap();
        let key = RsaPrivateKey::from_components(
            &n,
            &e,
            &d,
            Some(&p),
            Some(&q),
            Some(&dp),
            Some(&dq),
            Some(&qinv),
        )
        .unwrap();
        assert_eq!(key.public().size(), 256, "expected RSA-2048 key");

        let mut rng = SplitMix64::new(0x0204_8099);
        let mut c0 = Vec::with_capacity(pool);
        let mut c1 = Vec::with_capacity(pool);
        for _ in 0..pool {
            let session_len = 32;
            let mut session = vec![0u8; session_len];
            rng.fill_bytes(&mut session);
            // sep_pos = k - session_len - 1 = 223, PS is em[2..223] (221 bytes).
            let mut em_ok = vec![0u8; 256];
            em_ok[0] = 0x00;
            em_ok[1] = 0x02;
            rng.fill_bytes(&mut em_ok[2..223]);
            for b in &mut em_ok[2..223] {
                if *b == 0 {
                    *b = 0xff;
                }
            }
            em_ok[223] = 0x00;
            em_ok[224..].copy_from_slice(&session);
            let pkcs1_ok = key.public().encrypt_raw(&em_ok).unwrap();

            let mut oaep_msg = vec![0u8; 16];
            rng.fill_bytes(&mut oaep_msg);
            let oaep_ok = key
                .public()
                .encrypt_oaep(EvpHash::new_sha256, &mut rng, &oaep_msg)
                .unwrap();
            c0.push(Rsa2048OracleCase {
                pkcs1_ct: pkcs1_ok,
                oaep_ct: oaep_ok,
                session_key: session,
                oaep_msg,
                valid: true,
            });

            // Invalid PKCS#1 header and a raw block that is not OAEP.
            let mut em_bad = vec![0u8; 256];
            rng.fill_bytes(&mut em_bad);
            em_bad[0] = 0x00;
            em_bad[1] = 0x01;
            let pkcs1_bad = key.public().encrypt_raw(&em_bad).unwrap();
            let mut raw = vec![0u8; 256];
            rng.fill_bytes(&mut raw);
            raw[0] = 0x00;
            let oaep_bad = key.public().encrypt_raw(&raw).unwrap();
            c1.push(Rsa2048OracleCase {
                pkcs1_ct: pkcs1_bad,
                oaep_ct: oaep_bad,
                session_key: Vec::new(),
                oaep_msg: Vec::new(),
                valid: false,
            });
        }

        Self {
            key,
            classes: [c0, c1],
        }
    }

    /// Returns `(session_key_ok, oaep_ok)` for the class's expected behavior.
    fn exec_once(&self, class: usize, idx: usize, rng: &mut impl CryptoRng) -> (bool, bool) {
        let pool = &self.classes[class];
        let case = &pool[idx % pool.len()];
        let fallback = vec![0xa5u8; 32];
        let mut buf = fallback.clone();
        let session_res = self.key.decrypt_pkcs1v15_session_key_blinded(
            black_box(case.pkcs1_ct.as_slice()),
            &mut buf,
            rng,
        );
        let session_ok = if case.valid {
            session_res.is_ok() && buf == case.session_key
        } else {
            // Implicit rejection: Ok, and the fallback key is left unchanged.
            session_res.is_ok() && buf == fallback
        };
        let oaep_res = self.key.decrypt_oaep_blinded(
            EvpHash::new_sha256,
            black_box(case.oaep_ct.as_slice()),
            rng,
        );
        let oaep_ok = if case.valid {
            oaep_res.ok().as_deref() == Some(case.oaep_msg.as_slice())
        } else {
            oaep_res.is_err()
        };
        (black_box(session_ok), black_box(oaep_ok))
    }
}

/// Generate a valid 32-byte scalar in `[1, n - 1]` with top byte masked to
/// guarantee immediate acceptance without rejection retries.
fn random_scalar_bytes(rng: &mut SplitMix64) -> [u8; 32] {
    let mut b = [0u8; 32];
    rng.fill_bytes(&mut b);
    b[0] &= 0x7f;
    b[31] |= 1;
    b
}

struct EcdsaP256Case {
    sk: EcdsaPrivateKey,
    k: [u8; 32],
    digest: [u8; 32],
}

struct EcdsaP256Fixture {
    classes: [Vec<EcdsaP256Case>; 2],
}

impl EcdsaP256Fixture {
    fn new(pool: usize) -> Self {
        let mut rng = SplitMix64::new(0xec25_6005);
        // Class 0: extreme short / low-Hamming-weight d = 1 and k = 1
        // (255 leading zeros, 63 zero nibbles) to maximize sensitivity to
        // Minerva bit-length and zero-window scalar multiplication leaks.
        let mut tiny = [0u8; 32];
        tiny[31] = 0x01;

        let mut c0 = Vec::with_capacity(pool);
        let mut c1 = Vec::with_capacity(pool);
        for _ in 0..pool {
            c0.push(EcdsaP256Case {
                sk: EcdsaPrivateKey::from_bytes(CurveId::P256, &tiny).unwrap(),
                k: tiny,
                digest: [0x5au8; 32],
            });
            let d_bytes = random_scalar_bytes(&mut rng);
            let k_bytes = random_scalar_bytes(&mut rng);
            let mut dig = [0u8; 32];
            rng.fill_bytes(&mut dig);
            c1.push(EcdsaP256Case {
                sk: EcdsaPrivateKey::from_bytes(CurveId::P256, &d_bytes).unwrap(),
                k: k_bytes,
                digest: dig,
            });
        }

        Self { classes: [c0, c1] }
    }

    fn exec_once(&self, class: usize, idx: usize) -> EcdsaSignature {
        let pool = &self.classes[class];
        let case = &pool[idx % pool.len()];
        let mut nonce_rng = FixedBytesRng::new(case.k);
        black_box(
            black_box(&case.sk)
                .sign_prehash(black_box(&case.digest), &mut nonce_rng)
                .unwrap(),
        )
    }
}

struct Sm2Case {
    sk: Sm2PrivateKey,
    k: [u8; 32],
    msg: [u8; 32],
}

struct Sm2Fixture {
    classes: [Vec<Sm2Case>; 2],
}

impl Sm2Fixture {
    fn new(pool: usize) -> Self {
        let mut rng = SplitMix64::new(0x5a02_0006);
        // Class 0: extreme short / low-Hamming-weight d = 1 and k = 1
        // (255 leading zeros, 63 zero nibbles) vs random 255-bit scalars.
        let mut d_fixed_bytes = [0u8; 32];
        d_fixed_bytes[31] = 0x01;
        let mut k_fixed = [0u8; 32];
        k_fixed[31] = 0x01;

        let mut c0 = Vec::with_capacity(pool);
        let mut c1 = Vec::with_capacity(pool);
        for _ in 0..pool {
            c0.push(Sm2Case {
                sk: Sm2PrivateKey::from_bytes(&d_fixed_bytes).unwrap(),
                k: k_fixed,
                msg: [0xa5u8; 32],
            });
            let d_bytes = random_scalar_bytes(&mut rng);
            let k_bytes = random_scalar_bytes(&mut rng);
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut m);
            c1.push(Sm2Case {
                sk: Sm2PrivateKey::from_bytes(&d_bytes).unwrap(),
                k: k_bytes,
                msg: m,
            });
        }

        Self { classes: [c0, c1] }
    }

    fn exec_once(&self, class: usize, idx: usize) -> Sm2Signature {
        let pool = &self.classes[class];
        let case = &pool[idx % pool.len()];
        let mut nonce_rng = FixedBytesRng::new(case.k);
        black_box(
            black_box(&case.sk)
                .sign_default_id(black_box(&case.msg), &mut nonce_rng)
                .unwrap(),
        )
    }
}

struct Ed25519Case {
    sk: Ed25519PrivateKey,
    msg: [u8; 64],
}

struct Ed25519Fixture {
    classes: [Vec<Ed25519Case>; 2],
}

impl Ed25519Fixture {
    fn new(pool: usize) -> Self {
        let mut rng = SplitMix64::new(0xed25_5197);
        let mut c0 = Vec::with_capacity(pool);
        let mut c1 = Vec::with_capacity(pool);
        for _ in 0..pool {
            c0.push(Ed25519Case {
                sk: Ed25519PrivateKey::from_bytes([0u8; ed25519::SECRET_KEY_SIZE]),
                msg: [0u8; 64],
            });
            let mut sk = [0u8; ed25519::SECRET_KEY_SIZE];
            let mut msg = [0u8; 64];
            rng.fill_bytes(&mut sk);
            rng.fill_bytes(&mut msg);
            c1.push(Ed25519Case {
                sk: Ed25519PrivateKey::from_bytes(sk),
                msg,
            });
        }
        Self { classes: [c0, c1] }
    }

    fn exec_once(&self, class: usize, idx: usize) -> Ed25519Signature {
        let pool = &self.classes[class];
        let case = &pool[idx % pool.len()];
        black_box(black_box(&case.sk).sign(black_box(&case.msg)))
    }
}

struct MlKem768Fixture {
    sk: MlKemPrivateKey,
    valid_cts: Vec<(Vec<u8>, SharedSecret<32>)>,
    invalid_cts: Vec<Vec<u8>>,
}

impl MlKem768Fixture {
    fn new(pool: usize) -> Self {
        let mut rng = SplitMix64::new(0x0768_0008);
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        let sk = MlKemPrivateKey::from_seed(MlKemVariant::MlKem768, &seed).unwrap();
        let pk = sk.public_key();

        let mut valid_cts = Vec::with_capacity(pool);
        let mut invalid_cts = Vec::with_capacity(pool);
        for i in 0..pool {
            let mut m = [0u8; 32];
            rng.fill_bytes(&mut m);
            let (ct, ss) = pk.encapsulate_deterministic(&m).unwrap();
            let mut bad_ct = ct.clone();
            // Flip a ciphertext byte to force FO re-encryption mismatch ->
            // implicit rejection `J(z || c)`.
            let flip_idx = i % bad_ct.len();
            bad_ct[flip_idx] ^= 0x80;
            valid_cts.push((ct, ss));
            invalid_cts.push(bad_ct);
        }

        Self {
            sk,
            valid_cts,
            invalid_cts,
        }
    }

    /// Class 0: valid ciphertext (real shared secret).
    /// Class 1: corrupted ciphertext (constant-time implicit rejection).
    fn exec_once(&self, class: usize, idx: usize) -> SharedSecret<32> {
        let ct = if class == 0 {
            self.valid_cts[idx % self.valid_cts.len()].0.as_slice()
        } else {
            self.invalid_cts[idx % self.invalid_cts.len()].as_slice()
        };
        black_box(self.sk.decapsulate(black_box(ct)).unwrap())
    }
}

/// Shared non-inlined LCG workload so balanced calibration classes execute
/// identical machine instructions at identical alignment.
#[inline(never)]
fn lcg_work(seed: u64, rounds: usize) -> u64 {
    let mut acc = black_box(seed);
    for _ in 0..rounds {
        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
    }
    black_box(acc)
}

#[test]
fn welch_stats_math_and_cropping_accuracy() {
    // 1. Exact closed-form check for two small samples:
    // Class 0 = [10, 12, 14] -> mean = 12, var = 4, n = 3
    // Class 1 = [20, 22, 24] -> mean = 22, var = 4, n = 3
    // t = (12 - 22) / sqrt(4/3 + 4/3) = -10 / sqrt(8/3)
    let mut stats = WelchStats::new();
    for &x in &[10.0, 12.0, 14.0] {
        stats.push(0, x);
    }
    for &x in &[20.0, 22.0, 24.0] {
        stats.push(1, x);
    }
    let expected_t = -10.0 / (8.0_f64 / 3.0).sqrt();
    assert!((stats.mean(0) - 12.0).abs() < 1e-12);
    assert!((stats.mean(1) - 22.0).abs() < 1e-12);
    assert!((stats.variance(0) - 4.0).abs() < 1e-12);
    assert!((stats.t_value() - expected_t).abs() < 1e-12);

    // Zero-variance equal means and insufficient samples return 0.0;
    // zero-variance distinct means return +/-infinity (never silently masked as 0.0).
    let mut flat = WelchStats::new();
    assert_eq!(flat.t_value(), 0.0);
    flat.push(0, 5.0);
    flat.push(1, 5.0);
    assert_eq!(flat.t_value(), 0.0);
    flat.push(0, 5.0);
    flat.push(1, 5.0);
    assert_eq!(flat.t_value(), 0.0);

    let mut distinct_const = WelchStats::new();
    distinct_const.push(0, 5.0);
    distinct_const.push(0, 5.0);
    distinct_const.push(1, 10.0);
    distinct_const.push(1, 10.0);
    assert!(distinct_const.t_value().is_infinite() && distinct_const.t_value().is_sign_negative());
    assert!(distinct_const.abs_t() > T_THRESHOLD);

    // 2. Outlier cropping discards top-2% scheduling spikes on balanced data,
    // and exposes a genuine +50ns shift otherwise hidden by spike variance.
    let mut rng = SplitMix64::new(0x57a7_5001);
    let mut spiked_samples = Vec::with_capacity(400);
    for i in 0..200 {
        let base0 = 1000.0 + (rng.next_u64() % 20) as f64;
        let base1 = 1000.0 + (rng.next_u64() % 20) as f64;
        let v0 = if i < 4 { base0 + 5_000_000.0 } else { base0 };
        spiked_samples.push((0u8, v0));
        spiked_samples.push((1u8, base1));
    }
    let spiked_report = evaluate_samples(&spiked_samples, &CROP_PERCENTILES);
    assert!(spiked_report.uncropped.mean(0) > 50_000.0);
    assert_eq!(spiked_report.cropped[0].1.count(0), 196);
    assert!(spiked_report.cropped[0].1.mean(0) < 1025.0);
    assert!(
        spiked_report.max_abs_t() < T_THRESHOLD,
        "cropping should suppress top-2% outliers without false positive: {:?}",
        spiked_report
    );

    let mut masked_leak = Vec::with_capacity(400);
    for i in 0..200 {
        let spike = if i < 4 { 5_000_000.0 } else { 0.0 };
        masked_leak.push((0u8, 1000.0 + (i % 10) as f64 + spike));
        masked_leak.push((1u8, 1050.0 + (i % 10) as f64 + spike));
    }
    let masked_report = evaluate_samples(&masked_leak, &CROP_PERCENTILES);
    assert!(masked_report.uncropped.abs_t() < T_THRESHOLD);
    assert!(masked_report.max_abs_t() > 10.0);

    // Tail-only leak affecting 8% of class 1 (4% of pooled samples): p95 drops
    // all leaking samples, so `max_abs_t()` (uncropped + p99) MUST catch it.
    let mut tail_leak = Vec::with_capacity(2_000);
    for i in 0..1_000 {
        tail_leak.push((0u8, 1000.0 + (i % 10) as f64));
        let extra = if i < 80 { 5_000.0 } else { 0.0 };
        tail_leak.push((1u8, 1000.0 + (i % 10) as f64 + extra));
    }
    let tail_report = evaluate_samples(&tail_leak, &CROP_PERCENTILES);
    assert!(tail_report.uncropped.abs_t() > T_THRESHOLD);
    assert!(tail_report.max_abs_t() > T_THRESHOLD);

    // 3. Deterministic pairing/interleaving check for `collect_paired_timings`:
    // verify exact warmup + measured counts and that both (0,1) and (1,0)
    // execution orders occur under randomized pairing (no wall-clock threshold
    // in default unoptimized CI runs).
    let mut seq = Vec::with_capacity(540);
    let pairing_report = collect_paired_timings(20, 250, 0x1ea4_0001, |class, _| {
        seq.push(class as u8);
    });
    assert_eq!(seq.len(), 540);
    assert_eq!(
        (
            pairing_report.uncropped.count(0),
            pairing_report.uncropped.count(1)
        ),
        (250, 250)
    );
    let measured_pairs = &seq[40..];
    let mut zero_first = 0usize;
    let mut one_first = 0usize;
    for pair in measured_pairs.as_chunks::<2>().0 {
        match *pair {
            [0, 1] => zero_first += 1,
            [1, 0] => one_first += 1,
            other => panic!("unexpected pair order: {other:?}"),
        }
    }
    assert!(
        zero_first > 80 && one_first > 80,
        "imbalanced randomized pair order: {zero_first}/{one_first}"
    );
}

#[test]
fn smoke_test_all_ct_fixtures() {
    // 1. AES-GCM seal + valid open + tampered tag rejection
    let aes_gcm = AesGcmFixture::new(2, 64);
    let mut buf = vec![0u8; 64];
    let mut ct_copy = vec![0u8; 64];
    for class in 0..2 {
        let (first_byte, rejected) = aes_gcm.exec_once(class, 0, &mut buf, &mut ct_copy);
        assert!(rejected, "tampered tag must fail authentication");
        assert_eq!(ct_copy, aes_gcm.classes[class][0].pt);
        assert_eq!(first_byte, aes_gcm.classes[class][0].pt[0]);
    }

    // 2. GHASH
    let ghash = GhashFixture::new(2, 256);
    let tag0 = ghash.exec_once(0, 0);
    let tag1 = ghash.exec_once(1, 0);
    assert_ne!(tag0, tag1);

    // 3. RSA-1024 CRT exponentiation + RSA-2048 PKCS#1 v1.5 oracle fixtures
    let rsa_exp = Rsa1024CrtExpFixture::new(2);
    let res0 = rsa_exp.exec_once(0, 0);
    let ref0 = rsa_exp.classes[0][0]
        .base
        .mod_pow(&rsa_exp.classes[0][0].exp, &rsa_exp.p)
        .unwrap();
    assert_eq!(res0, ref0);
    let res1 = rsa_exp.exec_once(1, 0);
    let ref1 = rsa_exp.classes[1][0]
        .base
        .mod_pow(&rsa_exp.classes[1][0].exp, &rsa_exp.p)
        .unwrap();
    assert_eq!(res1, ref1);

    let rsa_oracle = Rsa2048Pkcs1OracleFixture::new(2);
    let mut blind_rng = SplitMix64::new(0x0b11_d004);
    let (session_ok, oaep_ok) = rsa_oracle.exec_once(0, 0, &mut blind_rng);
    assert!(session_ok && oaep_ok, "valid PKCS#1 session key and OAEP");
    let (session_ok, oaep_ok) = rsa_oracle.exec_once(1, 0, &mut blind_rng);
    assert!(
        session_ok && oaep_ok,
        "invalid padding: session key unchanged, OAEP rejected"
    );

    // 4. ECDSA P-256 sign (and verify both classes)
    let ecdsa_fix = EcdsaP256Fixture::new(2);
    let sig0 = ecdsa_fix.exec_once(0, 0);
    let pk0 = ecdsa_fix.classes[0][0].sk.public_key();
    pk0.verify_prehash(&ecdsa_fix.classes[0][0].digest, &sig0)
        .unwrap();
    let sig1 = ecdsa_fix.exec_once(1, 0);
    let pk1 = ecdsa_fix.classes[1][0].sk.public_key();
    pk1.verify_prehash(&ecdsa_fix.classes[1][0].digest, &sig1)
        .unwrap();

    // 5. SM2 sign (and verify both classes)
    let sm2_fix = Sm2Fixture::new(2);
    let sig0 = sm2_fix.exec_once(0, 0);
    let pk0 = sm2_fix.classes[0][0].sk.public_key();
    pk0.verify_default_id(&sm2_fix.classes[0][0].msg, &sig0)
        .unwrap();
    let sig1 = sm2_fix.exec_once(1, 0);
    let pk1 = sm2_fix.classes[1][0].sk.public_key();
    pk1.verify_default_id(&sm2_fix.classes[1][0].msg, &sig1)
        .unwrap();

    // 6. Ed25519 sign (and strictly verify both classes)
    let ed_fix = Ed25519Fixture::new(2);
    let sig0 = ed_fix.exec_once(0, 0);
    let pk0 = ed_fix.classes[0][0].sk.public_key();
    pk0.verify_strict(&ed_fix.classes[0][0].msg, &sig0).unwrap();
    let sig1 = ed_fix.exec_once(1, 0);
    let pk1 = ed_fix.classes[1][0].sk.public_key();
    pk1.verify_strict(&ed_fix.classes[1][0].msg, &sig1).unwrap();

    // 7. ML-KEM-768 decapsulate (valid vs invalid implicit rejection)
    let kem_fix = MlKem768Fixture::new(2);
    let ss_valid = kem_fix.exec_once(0, 0);
    assert_eq!(ss_valid, kem_fix.valid_cts[0].1);
    let ss_invalid = kem_fix.exec_once(1, 0);
    assert_ne!(ss_invalid, kem_fix.valid_cts[0].1);
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_harness_calibration() {
    let leaky_rounds = [512usize, 4_096usize];
    let leaky_report = collect_paired_timings(50, 1_000, 0x1ea4_0001, |class, i| {
        lcg_work(i as u64, leaky_rounds[class]);
    });
    leaky_report.print_summary("calibration_leaky");
    assert!(
        leaky_report.max_abs_t() > 10.0,
        "expected leaky branch |t| > 10.0, got {:.3}",
        leaky_report.max_abs_t()
    );

    let masks = [0x55aa_u64, 0xaa55_u64];
    let balanced_report = collect_paired_timings(50, 1_000, 0xba1a_0002, |class, i| {
        lcg_work(i as u64 ^ masks[class], 2_048);
    });
    balanced_report.print_summary("calibration_balanced");
    assert!(
        balanced_report.max_abs_t() < T_THRESHOLD,
        "expected balanced identical workload |t| < {T_THRESHOLD}, got {:.3}",
        balanced_report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_aes_gcm() {
    let fixture = AesGcmFixture::new(64, 1024);
    let mut buf = vec![0u8; 1024];
    let mut ct_copy = vec![0u8; 1024];

    let report = collect_paired_timings(50, 1_000, 0xd0de_0001, |class, i| {
        for r in 0..4 {
            fixture.exec_once(class, i * 4 + r, &mut buf, &mut ct_copy);
        }
    });
    report.print_summary("aes_gcm");
    assert!(
        report.max_abs_t() < T_THRESHOLD,
        "AES-GCM timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_aes_gcm_tag_verify() {
    let key = [0x42u8; 16];
    let nonce = [0x24u8; 12];
    let gcm = Aes::new(&key).unwrap().to_gcm().unwrap();
    let mut empty = [0u8; 0];
    let valid_tag = gcm
        .seal_in_place_separate_tag(&mut empty, &nonce, &[])
        .unwrap();

    let mut bad_tag_first = valid_tag;
    bad_tag_first[0] ^= 0x01;
    let mut bad_tag_last = valid_tag;
    bad_tag_last[15] ^= 0x01;
    let tags = [bad_tag_first, bad_tag_last];

    let report = collect_paired_timings(100, 2_000, 0xd0de_0101, |class, _| {
        let tag = &tags[class];
        for _ in 0..32 {
            let mut buf = [0u8; 0];
            let err = gcm.open_in_place_separate_tag(&mut buf, black_box(tag), &nonce, &[]);
            let _ = black_box(err.is_err());
        }
    });
    report.print_summary("aes_gcm_tag_verify");
    assert!(
        report.max_abs_t() < T_THRESHOLD,
        "AES-GCM tag verify timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_ghash() {
    let fixture = GhashFixture::new(32, 4096);

    let report = collect_paired_timings(50, 1_000, 0xd0de_0002, |class, i| {
        for r in 0..4 {
            fixture.exec_once(class, i * 4 + r);
        }
    });
    report.print_summary("ghash");
    assert!(
        report.max_abs_t() < T_THRESHOLD,
        "GHASH timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_rsa_crt_decrypt() {
    let exp_fixture = Rsa1024CrtExpFixture::new(64);
    let exp_report = collect_paired_timings(20, 500, 0xd0de_0003, |class, i| {
        exp_fixture.exec_once(class, i);
    });
    exp_report.print_summary("rsa_1024_crt_mod_pow");
    assert!(
        exp_report.max_abs_t() < T_THRESHOLD,
        "RSA-1024 CRT mod_pow_odd_consttime timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        exp_report.max_abs_t()
    );

    let oracle_fixture = Rsa2048Pkcs1OracleFixture::new(64);
    let mut rngs = [SplitMix64::new(0x0b11_d004), SplitMix64::new(0x0b11_d999)];
    let oracle_report = collect_paired_timings(10, 300, 0xd0de_0103, |class, i| {
        oracle_fixture.exec_once(class, i, &mut rngs[class]);
    });
    oracle_report.print_summary("rsa_2048_pkcs1v15_oracle");
    assert!(
        oracle_report.max_abs_t() < T_THRESHOLD,
        "RSA-2048 PKCS#1 v1.5 timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        oracle_report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_ecdsa_p256_sign() {
    let fixture = EcdsaP256Fixture::new(128);

    let report = collect_paired_timings(15, 300, 0xd0de_0004, |class, i| {
        fixture.exec_once(class, i);
    });
    report.print_summary("ecdsa_p256_sign");
    assert!(
        report.max_abs_t() < T_THRESHOLD,
        "ECDSA P-256 sign timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_sm2_sign() {
    let fixture = Sm2Fixture::new(128);

    let report = collect_paired_timings(15, 300, 0xd0de_0005, |class, i| {
        fixture.exec_once(class, i);
    });
    report.print_summary("sm2_sign");
    assert!(
        report.max_abs_t() < T_THRESHOLD,
        "SM2 sign timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_ed25519_sign() {
    let fixture = Ed25519Fixture::new(128);

    let report = collect_paired_timings(50, 1_000, 0xd0de_0006, |class, i| {
        for r in 0..4 {
            fixture.exec_once(class, i * 4 + r);
        }
    });
    report.print_summary("ed25519_sign");
    assert!(
        report.max_abs_t() < T_THRESHOLD,
        "Ed25519 sign timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        report.max_abs_t()
    );
}

#[test]
#[ignore = "statistical timing test: run with `cargo test --release -p crown --test ct_timing -- --ignored --nocapture`"]
fn ct_dudect_ml_kem_768_decapsulate() {
    let fixture = MlKem768Fixture::new(128);

    let report = collect_paired_timings(50, 1_000, 0xd0de_0007, |class, i| {
        fixture.exec_once(class, i);
    });
    report.print_summary("ml_kem_768_decapsulate");
    assert!(
        report.max_abs_t() < T_THRESHOLD,
        "ML-KEM-768 decapsulate timing leak suspected: max |t| = {:.3} >= {T_THRESHOLD}",
        report.max_abs_t()
    );
}
