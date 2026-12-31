use super::*;

fn hex_to_bn(s: &str) -> Bn {
    let bytes = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect::<alloc::vec::Vec<u8>>();
    Bn::from_be_bytes(&bytes)
}

#[test]
fn add_sub_mul_roundtrip() {
    let a = hex_to_bn("ffffffffffffffff0000000000000001");
    let b = hex_to_bn("123456789abcdef0123456789abcdef0");
    let sum = a.add(&b);
    assert_eq!(sum.sub(&b).unwrap(), a);
    assert_eq!(sum.sub(&a).unwrap(), b);

    let prod = a.mul(&b);
    let (q, r) = prod.divrem(&b).unwrap();
    assert_eq!(q, a);
    assert_eq!(r, Bn::zero());
}

#[test]
fn divrem_basic() {
    let a = hex_to_bn("deadbeefcafebabe0123456789abcdefdeadbeef");
    let b = hex_to_bn("abcdef0123456789");
    let (q, r) = a.divrem(&b).unwrap();
    assert_eq!(a, q.mul(&b).add(&r));
    assert!(r.lt(&b));

    // remainder by small divisor matches the generic path
    let r_small = a.rem_small(97);
    assert_eq!(
        r_small,
        a.modulus(&Bn::from_u64(97))
            .limbs
            .first()
            .copied()
            .unwrap_or(0)
    );
}

#[test]
fn bit_helpers() {
    let v = hex_to_bn("ff00ff00ff00ff00ff00ff00ff00ff00");
    assert_eq!(v.bit_len(), 128);
    assert!(v.bit(120));
    assert!(!v.is_odd());
    let mut odd = v.clone();
    odd.set_bit(0);
    assert!(odd.is_odd());
}

// A 512-bit odd modulus (primality is irrelevant for the Montgomery
// roundtrip).
const ODD_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01";

// Montgomery: (a * R) * (b * R) -> a * b (mod n) after converting back.
#[test]
fn montgomery_roundtrip() {
    let n = hex_to_bn(ODD_N);
    let a = hex_to_bn("123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
    let b = hex_to_bn("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");

    let mont = Montgomery::new(&n).unwrap();
    let am = mont.to_mont(&a);
    let bm = mont.to_mont(&b);
    let ab = mont.from_mont(&mont.mul(&am, &bm));
    assert_eq!(ab, a.modmul(&b, &n));

    // Exponentiation agrees with the plain square-and-multiply path.
    let e = hex_to_bn("010001");
    let expect = a.mod_pow(&e, &n).unwrap();
    let got = a.mod_pow_odd(&e, &n).unwrap();
    assert_eq!(expect, got);
}

#[test]
fn montgomery_wide_unreduced_inputs() {
    fn check(n: &Bn, a: &Bn, b: &Bn, e: &Bn) {
        let mont = Montgomery::new(n).unwrap();
        let am = mont.to_mont(a);
        let bm = mont.to_mont(b);
        assert!(am.lt(n), "to_mont(a) not reduced");
        assert!(bm.lt(n), "to_mont(b) not reduced");
        assert_eq!(mont.from_mont(&am), a.modulus(n), "to_mont/from_mont a");
        assert_eq!(
            mont.from_mont(&mont.mul(&am, &bm)),
            a.modmul(b, n),
            "montgomery mul"
        );
        assert_eq!(
            mont.from_mont(&mont.pow(&am, e)),
            a.mod_pow(e, n).unwrap(),
            "montgomery pow"
        );
    }

    // Modulus 1: every residue is 0, including a^0.
    let n = Bn::one();
    for a in [Bn::zero(), Bn::one(), Bn::from_u64(41)] {
        for e in [Bn::zero(), Bn::one(), Bn::from_u64(9)] {
            check(&n, &a, &Bn::from_u64(7), &e);
        }
    }
    assert_eq!(
        Bn::from_u64(9).mod_pow(&Bn::zero(), &Bn::one()).unwrap(),
        Bn::zero()
    );

    let moduli = [
        Bn::from_u64(3),
        Bn::from_u64(17),
        Bn::from_u64(65537),
        hex_to_bn("010000000000000001"),
        hex_to_bn(ODD_N),
    ];
    // 65-bit exponent so `pow` takes the wide window path on a small modulus.
    let exp_wide = hex_to_bn("010000000000000003");
    for n in &moduli {
        let same_width = Bn::from_u64(u64::MAX);
        let mut wider = hex_to_bn(&"ab".repeat(48));
        if wider.limbs.len() <= n.limbs.len() {
            wider.set_bit(n.bit_len() + 128);
        }
        assert!(wider.limbs.len() > n.limbs.len(), "expected extra limbs");
        assert!(!wider.lt(n));

        // Value 1 with explicit leading zero limbs: shorter than `n` numerically,
        // but wider in storage, which is what `mont_mul` would truncate.
        let mut padded = Bn::one();
        while padded.limbs.len() <= n.limbs.len() {
            padded.limbs.push(0);
        }
        assert!(padded.lt(n));
        assert!(padded.limbs.len() > n.limbs.len());

        let bases = [
            Bn::zero(),
            Bn::one(),
            n.clone(),
            n.add(&Bn::from_u64(2)),
            same_width,
            wider.clone(),
            padded,
        ];
        let exps = [Bn::zero(), Bn::one(), Bn::from_u64(5)];
        for a in &bases {
            for e in &exps {
                check(n, a, &n.add(&Bn::from_u64(9)), e);
            }
        }
        // Windowed exponentiation (exponent wider than 64 bits) against a
        // base wider than the modulus.
        check(n, &wider, &Bn::from_u64(3), &exp_wide);
    }
}

#[test]
fn modular_inverse() {
    // 3^-1 mod 11 == 4
    let inv = Bn::from_u64(3).mod_inverse(&Bn::from_u64(11)).unwrap();
    assert_eq!(inv, Bn::from_u64(4));

    // e = 65537 inverse mod (p-1)(q-1) for two small primes.
    let p = hex_to_bn("e7e2eeaf94a2ec4f78d070c14c4cee76");
    let q = hex_to_bn("d1c90a4444ba8e0af7f98c26d6cba869");
    let phi = p.sub(&Bn::one()).unwrap().mul(&q.sub(&Bn::one()).unwrap());
    let e = Bn::from_u64(65537);
    let d = e.mod_inverse(&phi).unwrap();
    // e * d == 1 (mod phi)
    let check = e.mul(&d).modulus(&phi);
    assert_eq!(check, Bn::one());

    // No inverse when gcd != 1.
    assert!(Bn::from_u64(4).mod_inverse(&Bn::from_u64(8)).is_err());
}

// Large division cross-checked against Python.
#[test]
fn divrem_large() {
    let a = hex_to_bn("073618bfc574218f09103b3205c35057d7477837e19cfde69e145cdbebf344fbe893b410ac4ed5c0713851ea9db6c97711a277fdbfb40500d15f54d39f869cc740480a1d640b42adb7a9aad95331e61658fc9e97e0e21b823afdc01adc6c889c73a42c647c44de32ea2e59092f77911b9757ecba09e47a021efbaac162aa56cd");
    let b = hex_to_bn("b6f675cc81e74ef5e8e25d940ed904759531985d5d9dc9f81818e811892f902bd23f0824128b2f330c5c7fd0a6a3a4506513270e269e0d37f2a74de452e6b439");
    let (q, r) = a.divrem(&b).unwrap();
    assert_eq!(q, hex_to_bn("0a170b3339263059f28c105d1fb17c2390c192cfd3ac94af0f21ddb66cad4a268d116ece1738f7d93d9c172411e20b8f6b0d549b6f03675a1600a35a099950d8"));
    assert_eq!(r, hex_to_bn("06b4cb4a23d5962217beaddbc496cb8e81973e0becd7b03898d190f9ebdacc0cb1e29c658cda1495e60af593bd04cf0fd630f1f29d0da9953f48f1a09f76b5"));
    assert_eq!(a, q.mul(&b).add(&r));
}

// The quotient estimate must be corrected against `b*rhat + u[j+n-2]`; with
// the wrong low half the estimate stays one too large for some operands and
// the division silently returns `q*v > u` (this case was found through
// wycheproof's RSA keys, where it panicked in debug builds).
#[test]
fn divrem_qhat_correction() {
    let a = hex_to_bn("ba28a6794d4ca9c767c98fb9736506ecae7c8f097ddfcbc9f3308ce500eb4e11");
    let b = hex_to_bn("60487e15580dc5ab6a8ad9cb24056361");
    let (q, r) = a.divrem(&b).unwrap();
    assert_eq!(q, hex_to_bn("01eef6a38c623da1b9fb8a9a2fca8ad47f"));
    assert_eq!(r, hex_to_bn("36e11e59b1091369e1f503288fa8acf2"));
    assert_eq!(a, q.mul(&b).add(&r));
    assert!(r.lt(&b));
}

// Randomised division: `q*v + r == u` with `r < v` pins q and r uniquely.
#[test]
fn divrem_random_roundtrip() {
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5eed);

    for _ in 0..200 {
        let v_bits = rng.random_range(65..1024usize);
        let u_bits = rng.random_range(v_bits..2048usize);

        let mut u = alloc::vec![0u8; u_bits.div_ceil(8)];
        let mut v = alloc::vec![0u8; v_bits.div_ceil(8)];
        rng.fill(&mut u[..]);
        rng.fill(&mut v[..]);
        // Odd leading bytes keep the operands at their intended size.
        u[0] |= 1;
        v[0] |= 1;

        let u = Bn::from_be_bytes(&u);
        let v = Bn::from_be_bytes(&v);
        if u.lt(&v) {
            continue;
        }

        let (q, r) = u.divrem(&v).unwrap();
        assert!(r.lt(&v));
        assert_eq!(u, q.mul(&v).add(&r));
    }
}

// x86_64-mont.pl bn_mul_mont vs the portable Montgomery implementation.
#[cfg(crown_x86_64_asm_exp)]
mod asm_tests {
    use super::*;

    fn to_limbs(bytes: &[u8], limbs: usize) -> Vec<u64> {
        let mut v = vec![0u64; limbs];
        let be = Bn::from_be_bytes(bytes)
            .to_be_bytes_padded(limbs * 8)
            .unwrap();
        for i in 0..limbs {
            v[i] = u64::from_be_bytes(
                be[be.len() - (i + 1) * 8..be.len() - i * 8]
                    .try_into()
                    .unwrap(),
            );
        }
        v
    }

    #[test]
    fn mul_mont_matches_portable() {
        // Odd 512-bit modulus (primality irrelevant for Montgomery mul).
        let n_be = hex_to_bn("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01").to_be_bytes_padded(64).unwrap();
        let n = Bn::from_be_bytes(&n_be);
        let num = 8;

        // n0 = -n^-1 mod 2^64 (n is odd).
        let n_lo = u64::from_be_bytes(n_be[56..64].try_into().unwrap());
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n_lo.wrapping_mul(inv)));
        }
        let n0 = inv.wrapping_neg();

        let mont = Montgomery::new(&n).unwrap();
        let n_limbs = to_limbs(&n_be, num);

        let mut rng = 0x5eedu64;
        for case in 0..4 {
            let a_be: Vec<u8> = (0..64)
                .map(|_| {
                    rng = rng.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(case);
                    (rng >> 24) as u8
                })
                .collect();
            let b_be: Vec<u8> = (0..64)
                .map(|_| {
                    rng = rng.wrapping_mul(0xbf58476d1ce4e5b9).wrapping_add(case + 9);
                    (rng >> 24) as u8
                })
                .collect();
            let a = Bn::from_be_bytes(&a_be).modulus(&n);
            let b = Bn::from_be_bytes(&b_be).modulus(&n);

            // Feed Montgomery forms: the routine returns a*b*R mod n, which
            // converts back to (a*b) mod n.
            let a_limbs = to_limbs(&mont.to_mont(&a).to_be_bytes(), num);
            let b_limbs = to_limbs(&mont.to_mont(&b).to_be_bytes(), num);

            let mut got = super::asm::mul_mont(&a_limbs, &b_limbs, &n_limbs, n0)
                .expect("bn_mul_mont supports 8 limbs");
            while got.last() == Some(&0) {
                got.pop();
            }
            let got_bn = Bn { limbs: got };
            let expect = a.mul(&b).modulus(&n);
            assert_eq!(mont.from_mont(&got_bn), expect, "case {case}");
        }
    }

    #[test]
    fn mul_mont_variable_path_small() {
        // The variable-length path accepts small odd limb counts (num=2)
        // and still matches the portable Montgomery multiplication.
        let n = [3u64, 1]; // 2^64 + 3
        let a = [5u64, 1];
        let b = [7u64, 2];
        let n_lo = n[0];
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n_lo.wrapping_mul(inv)));
        }
        let mut got = super::asm::mul_mont(&a, &b, &n, inv.wrapping_neg()).unwrap();
        // Assembly keeps a fixed limb width; compare the numeric value.
        while got.last() == Some(&0) {
            got.pop();
        }
        let bn_a = Bn { limbs: a.to_vec() };
        let bn_b = Bn { limbs: b.to_vec() };
        let bn_n = Bn { limbs: n.to_vec() };
        let mont = Montgomery::new(&bn_n).unwrap();
        let mut want = mont.mul(&bn_a, &bn_b).limbs.clone();
        while want.last() == Some(&0) {
            want.pop();
        }
        assert_eq!(got, want);
    }
}

/// pow_consttime must agree with the 4-bit windowed pow.
#[cfg(crown_x86_64_asm_exp)]
#[test]
fn pow_consttime_matches_windowed() {
    // 512-bit odd modulus
    let n_be = hex_to_bn("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01")
        .to_be_bytes_padded(64)
        .unwrap();
    let n = Bn::from_be_bytes(&n_be);
    let mont = Montgomery::new(&n).unwrap();

    let mut rng = 0xc0ffeeu64;
    for case in 0..6 {
        let mut a_be = [0u8; 64];
        let mut e_be = [0u8; 64];
        for b in a_be.iter_mut().chain(e_be.iter_mut()) {
            rng = rng.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(case);
            *b = (rng >> 24) as u8;
        }
        a_be[0] |= 1;
        e_be[0] |= 1;

        let a = Bn::from_be_bytes(&a_be).modulus(&n);
        let e = Bn::from_be_bytes(&e_be);
        let a_mont = mont.to_mont(&a);

        let got = mont.pow_consttime(&a_mont, &e);
        let want = mont.pow(&a_mont, &e);
        assert_eq!(got, want, "case {case}");
    }
}

/// 1024-bit counterpart; with the asm feature this exercises the
/// RSAZ_1024_mod_exp_avx2 driver path.
#[cfg(crown_x86_64_asm_exp)]
#[test]
fn pow_consttime_matches_windowed_1024() {
    let mut n_be = [0xffu8; 128];
    n_be[127] = 0x01; // odd, 1024-bit
    let n = Bn::from_be_bytes(&n_be);
    let mont = Montgomery::new(&n).unwrap();

    let mut rng = 0x5eed_1024u64;
    for case in 0..4 {
        let mut a_be = [0u8; 128];
        let mut e_be = [0u8; 128];
        for b in a_be.iter_mut().chain(e_be.iter_mut()) {
            rng = rng.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(case);
            *b = (rng >> 24) as u8;
        }
        a_be[0] |= 1;
        e_be[0] |= 1;

        let a = Bn::from_be_bytes(&a_be).modulus(&n);
        let e = Bn::from_be_bytes(&e_be);
        let a_mont = mont.to_mont(&a);

        let got = mont.pow_consttime(&a_mont, &e);
        let want = mont.pow(&a_mont, &e);
        assert_eq!(got, want, "case {case}");
    }
}

// rsaz-x86_64.pl / rsaz-avx2.pl helpers vs Bn arithmetic.
#[cfg(crown_x86_64_asm_exp)]
mod rsaz_tests {
    use super::*;
    use crate::internal::bn::rsaz;

    fn to_limbs(bytes: &[u8], limbs: usize) -> Vec<u64> {
        let mut v = vec![0u64; limbs];
        let be = Bn::from_be_bytes(bytes)
            .to_be_bytes_padded(limbs * 8)
            .unwrap();
        for i in 0..limbs {
            v[i] = u64::from_be_bytes(
                be[be.len() - (i + 1) * 8..be.len() - i * 8]
                    .try_into()
                    .unwrap(),
            );
        }
        v
    }

    fn bn_from_limbs(limbs: &[u64]) -> Bn {
        let mut v = limbs.to_vec();
        while v.last() == Some(&0) {
            v.pop();
        }
        Bn { limbs: v }
    }

    fn n0_of(n: &Bn) -> u64 {
        let n_lo = n.limbs.first().copied().unwrap_or(0);
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n_lo.wrapping_mul(inv)));
        }
        inv.wrapping_neg()
    }

    fn has_avx2() -> bool {
        rsaz::has_avx2()
    }

    // Odd 512-bit modulus (primality irrelevant for Montgomery).
    const N512: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01";

    #[test]
    fn rsaz_512_mul_matches_portable() {
        let n_be = hex_to_bn(N512).to_be_bytes_padded(64).unwrap();
        let n = Bn::from_be_bytes(&n_be);
        let n_limbs = to_limbs(&n_be, 8);
        let n0 = n0_of(&n);
        let mont = Montgomery::new(&n).unwrap();

        let mut rng = 0x512u64;
        for case in 0..4 {
            let a_be: Vec<u8> = (0..64)
                .map(|_| {
                    rng = rng.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(case);
                    (rng >> 24) as u8
                })
                .collect();
            let b_be: Vec<u8> = (0..64)
                .map(|_| {
                    rng = rng.wrapping_mul(0xbf58476d1ce4e5b9).wrapping_add(case + 3);
                    (rng >> 24) as u8
                })
                .collect();
            let a = Bn::from_be_bytes(&a_be).modulus(&n);
            let b = Bn::from_be_bytes(&b_be).modulus(&n);

            let a_mont = to_limbs(&mont.to_mont(&a).to_be_bytes_padded(64).unwrap(), 8);
            let b_mont = to_limbs(&mont.to_mont(&b).to_be_bytes_padded(64).unwrap(), 8);

            let mut out = [0u64; 8];
            rsaz::mul_512(&mut out, &a_mont, &b_mont, &n_limbs, n0);
            let got = mont.from_mont(&bn_from_limbs(&out));
            assert_eq!(got, a.modmul(&b, &n), "case {case}");
        }
    }

    #[test]
    fn rsaz_512_sqr_mul_by_one_roundtrip() {
        let n_be = hex_to_bn(N512).to_be_bytes_padded(64).unwrap();
        let n = Bn::from_be_bytes(&n_be);
        let n_limbs = to_limbs(&n_be, 8);
        let n0 = n0_of(&n);
        let mont = Montgomery::new(&n).unwrap();

        let a = hex_to_bn("123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0")
            .modulus(&n);
        let a_mont = to_limbs(&mont.to_mont(&a).to_be_bytes_padded(64).unwrap(), 8);

        // One Montgomery square keeps the Montgomery form: (aR)^2 * R^-1 = a^2 R.
        let mut sq = [0u64; 8];
        rsaz::sqr_512(&mut sq, &a_mont, &n_limbs, n0, 1);
        let got = mont.from_mont(&bn_from_limbs(&sq));
        assert_eq!(got, a.modmul(&a, &n));

        // Two successive squares: a^(2^2) in Montgomery form.
        let mut sq2 = [0u64; 8];
        rsaz::sqr_512(&mut sq2, &sq, &n_limbs, n0, 1);
        let want2 = a.modmul(&a, &n).modmul(&a.modmul(&a, &n), &n);
        assert_eq!(mont.from_mont(&bn_from_limbs(&sq2)), want2);

        // mul_by_one is the reduction-by-1: leaves Montgomery form.
        let mut out = [0u64; 8];
        rsaz::mul_by_one_512(&mut out, &a_mont, &n_limbs, n0);
        assert_eq!(bn_from_limbs(&out), a);
    }

    #[test]
    fn rsaz_512_scatter_gather_roundtrip() {
        let mut tbl = vec![0u64; rsaz::SCATTER4_STRIDE * rsaz::LIMBS_512];
        let val = [1u64, 2, 3, 4, 5, 6, 7, 8];
        rsaz::scatter4_512(&mut tbl, &val, 3);
        let mut got = [0u64; 8];
        rsaz::gather4_512(&mut got, &tbl, 3);
        assert_eq!(got, val);

        // Other slots stay zero.
        rsaz::gather4_512(&mut got, &tbl, 9);
        assert_eq!(got, [0u64; 8]);
    }

    #[test]
    fn rsaz_512_mul_scatter_gather_consistent() {
        let n_be = hex_to_bn(N512).to_be_bytes_padded(64).unwrap();
        let n = Bn::from_be_bytes(&n_be);
        let n_limbs = to_limbs(&n_be, 8);
        let n0 = n0_of(&n);
        let mont = Montgomery::new(&n).unwrap();

        let a = hex_to_bn("1111111111111111111111111111111111111111111111111111111111111111")
            .modulus(&n);
        let b = hex_to_bn("2222222222222222222222222222222222222222222222222222222222222222")
            .modulus(&n);
        let a_mont = to_limbs(&mont.to_mont(&a).to_be_bytes_padded(64).unwrap(), 8);
        let mut acc = to_limbs(&mont.to_mont(&b).to_be_bytes_padded(64).unwrap(), 8);

        // mul_scatter4 computes acc = a * acc * R^-1 mod n and scatters it.
        let mut tbl = vec![0u64; rsaz::SCATTER4_STRIDE * rsaz::LIMBS_512];
        rsaz::mul_scatter4_512(&mut acc, &a_mont, &n_limbs, n0, &mut tbl, 3);
        assert_eq!(mont.from_mont(&bn_from_limbs(&acc)), a.modmul(&b, &n));

        let mut gathered = [0u64; 8];
        rsaz::gather4_512(&mut gathered, &tbl, 3);
        assert_eq!(&gathered[..], &acc[..]);

        // mul_gather4 is the same product against a table slot: a * tbl[3] * R^-1.
        let mut out = [0u64; 8];
        rsaz::mul_gather4_512(&mut out, &a_mont, &tbl, &n_limbs, n0, 3);
        // Mont(a) * Mont(a*b) * R^-1 = a^2 b R  ->  from_mont gives a^2*b mod n.
        let want = a.modmul(&a, &n).modmul(&b, &n);
        assert_eq!(mont.from_mont(&bn_from_limbs(&out)), want);
    }

    #[test]
    fn rsaz_1024_norm_red_roundtrip() {
        if !has_avx2() {
            return;
        }
        let n = hex_to_bn(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01",
        );
        let a = hex_to_bn(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        for (i, v) in [&n, &a].into_iter().enumerate() {
            let norm = to_limbs(&v.to_be_bytes_padded(128).unwrap(), 16);
            let mut red = [0u64; rsaz::RED_LEN];
            rsaz::norm2red_1024(&mut red, &norm);
            let mut back = [0u64; 16];
            rsaz::red2norm_1024(&mut back, &red);
            assert_eq!(&back[..], &norm[..], "roundtrip {i}");
        }
    }

    #[test]
    fn rsaz_1024_mul_avx2_montgomery() {
        if !has_avx2() {
            return;
        }
        // Odd 1024-bit modulus.
        let n_be = hex_to_bn(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01",
        )
        .to_be_bytes_padded(128)
        .unwrap();
        let n = Bn::from_be_bytes(&n_be);
        let n0 = n0_of(&n);

        let mut rng = 0x1024u64;
        for case in 0..3 {
            let a_be: Vec<u8> = (0..128)
                .map(|_| {
                    rng = rng.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(case);
                    (rng >> 24) as u8
                })
                .collect();
            let b_be: Vec<u8> = (0..128)
                .map(|_| {
                    rng = rng.wrapping_mul(0xbf58476d1ce4e5b9).wrapping_add(case + 7);
                    (rng >> 24) as u8
                })
                .collect();
            let a = Bn::from_be_bytes(&a_be).modulus(&n);
            let b = Bn::from_be_bytes(&b_be).modulus(&n);

            let mut a_red = [0u64; rsaz::RED_LEN];
            let mut b_red = [0u64; rsaz::RED_LEN];
            let mut n_red = [0u64; rsaz::RED_LEN];
            rsaz::norm2red_1024(
                &mut a_red,
                &to_limbs(&a.to_be_bytes_padded(128).unwrap(), 16),
            );
            rsaz::norm2red_1024(
                &mut b_red,
                &to_limbs(&b.to_be_bytes_padded(128).unwrap(), 16),
            );
            rsaz::norm2red_1024(&mut n_red, &to_limbs(&n_be, 16));

            let mut r_red = [0u64; rsaz::RED_LEN];
            rsaz::mul_1024_avx2(&mut r_red, &a_red, &b_red, &n_red, n0);
            let mut r_norm = [0u64; 16];
            rsaz::red2norm_1024(&mut r_norm, &r_red);

            // AMM uses R = 2^(29*36) = 2^1044; the result is a*b*R^-1 mod n
            // (possibly plus a small multiple of n from lazy reduction).
            let mut r = Bn::zero();
            r.set_bit(1044);
            let rinv = r.mod_inverse(&n).unwrap();
            let expect = a.modmul(&b, &n).modmul(&rinv, &n);
            let got = bn_from_limbs(&r_norm).modulus(&n);
            assert_eq!(got, expect, "case {case}");

            // Single Montgomery square: a^2 * R^-1 mod n.
            let mut s_red = [0u64; rsaz::RED_LEN];
            rsaz::sqr_1024_avx2(&mut s_red, &a_red, &n_red, n0, 1);
            let mut s_norm = [0u64; 16];
            rsaz::red2norm_1024(&mut s_norm, &s_red);
            let expect_sq = a.modmul(&a, &n).modmul(&rinv, &n);
            let got_sq = bn_from_limbs(&s_norm).modulus(&n);
            assert_eq!(got_sq, expect_sq, "sqr case {case}");
        }
    }

    #[test]
    fn rsaz_1024_scatter_gather_roundtrip() {
        if !has_avx2() {
            return;
        }
        // gather5 loads the table with vmovdqa, so the table must be
        // 32-byte aligned (OpenSSL 64-byte-aligns its storage for this).
        #[repr(align(64))]
        struct Aligned<T>(T);
        let mut tbl = Aligned([0u64; rsaz::SCATTER5_WORDS]);
        // scatter5/gather5 move 36 digits (288 bytes); the 4 pad words at
        // the end of the 40-word redundant form always come back zero.
        let mut val = vec![0u64; rsaz::RED_LEN];
        for (i, w) in val.iter_mut().take(36).enumerate() {
            *w = i as u64 * 3 + 1;
        }
        rsaz::scatter5_1024_avx2(&mut tbl.0, &val, 5);
        let mut got = vec![0u64; rsaz::RED_LEN];
        rsaz::gather5_1024_avx2(&mut got, &tbl.0, 5);
        assert_eq!(got, val);

        rsaz::gather5_1024_avx2(&mut got, &tbl.0, 11);
        assert_eq!(got, vec![0u64; rsaz::RED_LEN]);
    }
}

/// The RSAZ drivers must actually be taken for 512/1024-bit moduli (and
/// match the windowed pow).
#[cfg(crown_x86_64_asm_exp)]
#[test]
fn rsaz_mod_exp_driver_matches_windowed() {
    let mut rng = 0xabcd_ef01u64;
    for limbs in [8usize, 16usize] {
        if limbs == 16 && !rsaz::avx2_eligible() {
            continue;
        }
        // Odd modulus (composite is fine for the arithmetic).
        let mut n_limbs = vec![0u64; limbs];
        for (i, slot) in n_limbs.iter_mut().enumerate() {
            rng = rng.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(i as u64);
            *slot = rng;
        }
        n_limbs[0] |= 1;
        n_limbs[limbs - 1] |= 1 << 63;
        let n = Bn { limbs: n_limbs };
        let mont = Montgomery::new(&n).unwrap();
        for case in 0..4u64 {
            let mut a_limbs = vec![0u64; limbs];
            let mut e_limbs = vec![0u64; limbs];
            for slot in a_limbs.iter_mut().chain(e_limbs.iter_mut()) {
                rng = rng.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(case);
                *slot = rng;
            }
            a_limbs[limbs - 1] &= 1 << 63; // keep a < n
            let a = Bn { limbs: a_limbs };
            let a = a.modulus(&n);
            let e = Bn { limbs: e_limbs };
            let a_mont = mont.to_mont(&a);
            let got = rsaz::mod_exp(&mont, &a_mont, &e).expect("rsaz driver");
            let want = mont.pow(&a_mont, &e);
            assert_eq!(got, want, "limbs={limbs} case={case}");
        }
    }
}

#[test]
fn mont_finish_s1_ct_boundaries() {
    // Modulus with top bit set (so 2n - 1 overflows into raw[s] = 1) and
    // modulus with top bit clear (so 2n - 1 fits with raw[s] = 0).
    let moduli = [
        Bn::from_u64(1),
        Bn::from_u64(3),
        Bn::from_u64(0x7fff_ffff_ffff_fffd),
        Bn::from_u64(0xffff_ffff_ffff_fffd),
        hex_to_bn(ODD_N),
        hex_to_bn("007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01"),
    ];

    for n in &moduli {
        let mont = Montgomery::new(n).unwrap();
        let s = mont.limbs;
        let two_n_minus_1 = n.add(n).sub(&Bn::one()).unwrap();
        let candidates = [
            Bn::zero(),
            n.sub(&Bn::one()).unwrap(),
            n.clone(),
            if n.is_one() {
                Bn::one()
            } else {
                n.add(&Bn::one())
            },
            two_n_minus_1,
        ];

        for cand in &candidates {
            let mut raw = alloc::vec![0u64; s + 1];
            for (dst, &src) in raw.iter_mut().zip(cand.limbs.iter()) {
                *dst = src;
            }
            let mut diff = alloc::vec![0u64; s];
            mont.mont_finish_s1_ct(&mut raw, &mut diff);
            assert_eq!(raw[s], 0, "top limb must be cleared");
            let mut got = Bn {
                limbs: raw[..s].to_vec(),
            };
            got.normalize();
            assert_eq!(got, cand.modulus(n));
        }
    }
}

#[test]
fn pow_consttime_soft_edge_cases() {
    let mut two64_plus_1 = Bn::zero();
    two64_plus_1.set_bit(64);
    let two64_plus_1 = two64_plus_1.add(&Bn::one());

    let moduli = [
        Bn::from_u64(1),
        Bn::from_u64(3),
        Bn::from_u64(17),
        Bn::from_u64(0xffff_ffff_ffff_fffd),
        two64_plus_1,
        hex_to_bn(ODD_N),
    ];

    for n in &moduli {
        let mont = Montgomery::new(n).unwrap();
        let n_minus_1 = n.sub(&Bn::one()).unwrap();
        let bases = [
            Bn::zero(),
            Bn::one().modulus(n),
            Bn::from_u64(2).modulus(n),
            hex_to_bn("123456789abcdef0fedcba9876543210").modulus(n),
            n_minus_1.clone(),
        ];
        let exponents = [
            Bn::zero(),
            Bn::one(),
            Bn::from_u64(2),
            Bn::from_u64(3),
            Bn::from_u64(15),
            Bn::from_u64(16),
            Bn::from_u64(17),
            Bn::from_u64(65537),
            // Leading-zero exponent relative to 512-bit modulus.
            hex_to_bn("000000000000000000000000000000010203040506070809"),
            // Full-width exponent (~modulus).
            n_minus_1,
            // Exponent larger than the modulus.
            n.add(&Bn::from_u64(12345)),
            n.add(n).add(&Bn::from_u64(7)),
        ];

        for a in &bases {
            let a_mont = mont.to_mont(a);
            for e in &exponents {
                let got = mont.pow_consttime_soft(&a_mont, e);
                let want = mont.pow(&a_mont, e);
                assert_eq!(got, want, "n={n:?} a={a:?} e={e:?}");

                let got_norm = a.mod_pow_odd_consttime(e, n).unwrap();
                let want_norm = a.mod_pow(e, n).unwrap();
                assert_eq!(got_norm, want_norm, "mod_pow_odd_consttime mismatch");
            }
        }
    }

    // Zero and even moduli must be rejected cleanly.
    let expected_odd_err = Err(CryptoError::InvalidParameter(
        crate::error::ParameterError::InvalidDomain,
    ));
    assert_eq!(
        Bn::from_u64(3).mod_pow_odd_consttime(&Bn::from_u64(5), &Bn::zero()),
        expected_odd_err
    );
    assert_eq!(
        Bn::from_u64(3).mod_pow_odd_consttime(&Bn::from_u64(5), &Bn::from_u64(2)),
        expected_odd_err
    );
    assert_eq!(
        Bn::from_u64(3).mod_pow_odd_consttime(&Bn::from_u64(5), &Bn::from_u64(16)),
        expected_odd_err
    );

    // Unreduced bases (a >= n) must reduce cleanly and match mod_pow.
    let n = hex_to_bn(ODD_N);
    let e = Bn::from_u64(65537);
    for unreduced in [
        n.clone(),
        n.add(&Bn::one()),
        n.add(&n).add(&Bn::from_u64(5)),
    ] {
        assert_eq!(
            unreduced.mod_pow_odd_consttime(&e, &n).unwrap(),
            unreduced.mod_pow(&e, &n).unwrap()
        );
    }
}

#[test]
fn pow_consttime_soft_large_moduli() {
    let mut rng = 0x91a2_b3c4_d5e6_f708u64;
    let mut fill_bytes = |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            rng = rng
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(0xbf58_476d_1ce4_e5b9);
            *b = (rng >> 32) as u8;
        }
    };

    for byte_len in [64usize, 128, 256] {
        let mut n_be = alloc::vec![0u8; byte_len];
        fill_bytes(&mut n_be);
        n_be[0] |= 0x80;
        n_be[byte_len - 1] |= 1;
        let n = Bn::from_be_bytes(&n_be);
        let mont = Montgomery::new(&n).unwrap();

        let mut a_be = alloc::vec![0u8; byte_len];
        fill_bytes(&mut a_be);
        let a = Bn::from_be_bytes(&a_be).modulus(&n);
        let a_mont = mont.to_mont(&a);

        // Build exponents with varying bit widths: 0, 1, 17, many leading zeros,
        // full modulus width, and larger than modulus.
        let mut short_e_be = alloc::vec![0u8; byte_len / 4];
        fill_bytes(&mut short_e_be);
        short_e_be[0] |= 0x80;

        let mut full_e_be = alloc::vec![0u8; byte_len];
        fill_bytes(&mut full_e_be);
        full_e_be[0] |= 0x80;

        let mut wide_e_be = alloc::vec![0u8; byte_len + 5];
        fill_bytes(&mut wide_e_be);
        wide_e_be[0] |= 0x80;

        let exponents = [
            Bn::zero(),
            Bn::one(),
            Bn::from_u64(65537),
            Bn::from_be_bytes(&short_e_be),
            Bn::from_be_bytes(&full_e_be).modulus(&n),
            Bn::from_be_bytes(&wide_e_be),
        ];

        for (idx, e) in exponents.iter().enumerate() {
            let got = mont.pow_consttime_soft(&a_mont, e);
            let want = mont.pow(&a_mont, e);
            assert_eq!(got, want, "bits={} case={idx}", byte_len * 8);

            let got_norm = a.mod_pow_odd_consttime(e, &n).unwrap();
            assert_eq!(
                got_norm,
                mont.from_mont(&want),
                "bits={} case={idx}",
                byte_len * 8
            );
        }
    }
}

#[test]
fn sub_mod_consttime_cases() {
    let mut two64_plus_5 = Bn::zero();
    two64_plus_5.set_bit(64);
    let two64_plus_5 = two64_plus_5.add(&Bn::from_u64(5));

    let moduli = [
        Bn::from_u64(11),
        Bn::from_u64(u64::MAX),
        two64_plus_5,
        hex_to_bn(ODD_N),
    ];

    for m in &moduli {
        let m1 = m.sub(&Bn::one()).unwrap();
        let m2 = m1.sub(&Bn::one()).unwrap();
        let vals = [
            Bn::zero(),
            Bn::one(),
            Bn::from_u64(2),
            hex_to_bn("0123456789abcdef0123456789abcdef").modulus(m),
            m2,
            m1,
        ];
        for a in &vals {
            for b in &vals {
                let got = a.sub_mod_consttime(b, m);
                let want = sub_mod(a, b, m);
                assert_eq!(got, want, "m={m:?} a={a:?} b={b:?}");
            }
        }
    }
}

const P256_N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P384_N: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const P521_N: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
const SM2_N: &str = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123";

#[test]
fn add_mod_consttime_cases() {
    let mut two64 = Bn::zero();
    two64.set_bit(64);
    let two64_plus_5 = two64.add(&Bn::from_u64(5));

    let moduli = [
        Bn::one(),
        Bn::from_u64(2),
        Bn::from_u64(3),
        Bn::from_u64(11),
        Bn::from_u64(0x7fff_ffff_ffff_fffd),
        Bn::from_u64(u64::MAX),
        two64,
        two64_plus_5,
        hex_to_bn(ODD_N),
        hex_to_bn(P256_N),
        hex_to_bn(P384_N),
        hex_to_bn(P521_N),
        hex_to_bn(SM2_N),
    ];

    for m in &moduli {
        let m1 = m.sub(&Bn::one()).unwrap();
        let m2 = if m1.is_zero() {
            Bn::zero()
        } else {
            m1.sub(&Bn::one()).unwrap()
        };
        let mut half = m.clone();
        half.shr1();
        let vals = [
            Bn::zero(),
            Bn::one().modulus(m),
            Bn::from_u64(2).modulus(m),
            half,
            hex_to_bn("0123456789abcdef0123456789abcdef").modulus(m),
            m2,
            m1,
        ];
        for a in &vals {
            for b in &vals {
                let got = a.add_mod_consttime(b, m);
                let want = a.add(b).modulus(m);
                assert_eq!(got, want, "m={m:?} a={a:?} b={b:?}");
                assert!(got.lt(m));
            }
        }
    }
}

#[test]
fn mod_mul_odd_consttime_cases() {
    let expected_err = Err(CryptoError::InvalidParameter(
        crate::error::ParameterError::InvalidDomain,
    ));
    // Even, zero, and one moduli must be rejected cleanly.
    for bad_m in [
        Bn::zero(),
        Bn::one(),
        Bn::from_u64(2),
        Bn::from_u64(4),
        hex_to_bn("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"),
    ] {
        assert_eq!(
            Bn::from_u64(3).mod_mul_odd_consttime(&Bn::from_u64(5), &bad_m),
            expected_err,
            "bad modulus {bad_m:?} must fail"
        );
    }

    let mut two64_plus_1 = Bn::zero();
    two64_plus_1.set_bit(64);
    let two64_plus_1 = two64_plus_1.add(&Bn::one());

    let moduli = [
        Bn::from_u64(3),
        Bn::from_u64(5),
        Bn::from_u64(11),
        Bn::from_u64(0x7fff_ffff_ffff_fffd),
        Bn::from_u64(u64::MAX),
        two64_plus_1,
        hex_to_bn(ODD_N),
        hex_to_bn(P256_N),
        hex_to_bn(P384_N),
        hex_to_bn(P521_N),
        hex_to_bn(SM2_N),
    ];

    for m in &moduli {
        let s = m.limbs.len();
        let m1 = m.sub(&Bn::one()).unwrap();
        let m2 = m1.sub(&Bn::one()).unwrap();
        // Maximum s-limb operand (R - 1), exercising the exact upper bound of CIOS.
        let r_minus_1 = Bn {
            limbs: alloc::vec![u64::MAX; s],
        };
        // Wide operand spanning >= 3 chunks (> 2s limbs) to exercise multi-iteration Horner folding.
        let mut wide_3 = Bn {
            limbs: alloc::vec![0xdead_beef_cafe_babe; 2 * s + 1],
        };
        wide_3.normalize();
        let vals = [
            Bn::zero(),
            Bn::one(),
            Bn::from_u64(2),
            hex_to_bn("0123456789abcdef0123456789abcdef0123456789abcdef").modulus(m),
            m2,
            m1,
            m.clone(),
            m.add(&Bn::one()),
            r_minus_1,
            wide_3,
        ];
        for a in &vals {
            for b in &vals {
                let got = a.mod_mul_odd_consttime(b, m).unwrap();
                let want = a.modmul(b, m);
                assert_eq!(got, want, "m={m:?} a={a:?} b={b:?}");
                assert!(got.lt(m));
            }
        }
    }
}

#[test]
fn mod_inv_prime_consttime_cases() {
    let expected_mod_err = Err(CryptoError::InvalidParameter(
        crate::error::ParameterError::InvalidDomain,
    ));
    let expected_zero_err = Err(CryptoError::InvalidParameter(
        crate::error::ParameterError::InvalidValue,
    ));

    // Zero, one, two, and even moduli must be rejected cleanly.
    for bad_p in [
        Bn::zero(),
        Bn::one(),
        Bn::from_u64(2),
        Bn::from_u64(4),
        Bn::from_u64(16),
        hex_to_bn("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"),
    ] {
        assert_eq!(
            Bn::from_u64(1).mod_inv_prime_consttime(&bad_p),
            expected_mod_err,
            "bad prime {bad_p:?} must fail"
        );
    }

    let primes = [
        Bn::from_u64(3),
        Bn::from_u64(5),
        Bn::from_u64(11),
        Bn::from_u64(65537),
        Bn::from_u64(0x1fff_ffff_ffff_ffff), // 2^61 - 1
        Bn::from_u64(0xffff_ffff_ffff_ffc5), // 2^64 - 59
        hex_to_bn(P256_N),
        hex_to_bn(P384_N),
        hex_to_bn(P521_N),
        hex_to_bn(SM2_N),
    ];

    for p in &primes {
        // Multiples of p (0 mod p) must return an error.
        for zero_mod in [Bn::zero(), p.clone(), p.add(p), p.mul(&Bn::from_u64(3))] {
            assert_eq!(
                zero_mod.mod_inv_prime_consttime(p),
                expected_zero_err,
                "zero mod p must fail for p={p:?} a={zero_mod:?}"
            );
        }

        let p_minus_1 = p.sub(&Bn::one()).unwrap();
        let candidates = [
            Bn::one(),
            Bn::from_u64(2),
            p_minus_1.clone(),
            p.add(&Bn::one()),
            p.add(&p_minus_1),
            hex_to_bn("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"),
            hex_to_bn(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
        ];

        for a in &candidates {
            if a.modulus(p).is_zero() {
                continue;
            }
            let inv = a.mod_inv_prime_consttime(p).unwrap();
            let want = a.mod_inverse(p).unwrap();
            assert_eq!(inv, want, "p={p:?} a={a:?}");
            assert!(inv.lt(p));
            assert_eq!(a.mod_mul_odd_consttime(&inv, p).unwrap(), Bn::one());
        }

        // Edge checks: 1^-1 = 1 and (p - 1)^-1 = p - 1.
        assert_eq!(Bn::one().mod_inv_prime_consttime(p).unwrap(), Bn::one());
        assert_eq!(p_minus_1.mod_inv_prime_consttime(p).unwrap(), p_minus_1);
    }
}

#[test]
fn ct_in_range_1_to_cases() {
    assert!(!Bn::zero().ct_in_range_1_to(&Bn::zero()));
    assert!(!Bn::one().ct_in_range_1_to(&Bn::zero()));
    assert!(!Bn::zero().ct_in_range_1_to(&Bn::one()));
    assert!(!Bn::one().ct_in_range_1_to(&Bn::one()));
    assert!(!Bn::zero().ct_in_range_1_to(&Bn::from_u64(2)));
    assert!(Bn::one().ct_in_range_1_to(&Bn::from_u64(2)));
    assert!(!Bn::from_u64(2).ct_in_range_1_to(&Bn::from_u64(2)));

    let mut two64 = Bn::zero();
    two64.set_bit(64);

    for hex_n in [P256_N, P384_N, P521_N, SM2_N] {
        let n = hex_to_bn(hex_n);
        assert!(!Bn::zero().ct_in_range_1_to(&n));
        assert!(Bn::one().ct_in_range_1_to(&n));
        assert!(Bn::from_u64(u64::MAX).ct_in_range_1_to(&n));
        assert!(n.sub(&Bn::one()).unwrap().ct_in_range_1_to(&n));
        assert!(!n.ct_in_range_1_to(&n));
        assert!(!n.add(&Bn::one()).ct_in_range_1_to(&n));

        // Same limb count, self < n, but low limb > n.limbs[0] (upper limb must drive borrow).
        let mut lt_mixed = n.sub(&two64).unwrap();
        lt_mixed.limbs[0] = u64::MAX;
        assert!(lt_mixed.lt(&n));
        assert!(lt_mixed.ct_in_range_1_to(&n));

        // Same limb count, self > n, but low limb < n.limbs[0] (upper limb must clear borrow).
        let mut gt_mixed = n.clone();
        let bump = (1..gt_mixed.limbs.len())
            .rfind(|&j| gt_mixed.limbs[j] < u64::MAX)
            .unwrap();
        gt_mixed.limbs[bump] += 1;
        gt_mixed.limbs[0] = 0;
        assert!(n.lt(&gt_mixed));
        assert!(!gt_mixed.ct_in_range_1_to(&n));

        let mut wide = n.clone();
        wide.set_bit(n.bit_len() + 64);
        assert!(!wide.ct_in_range_1_to(&n));
    }
}
