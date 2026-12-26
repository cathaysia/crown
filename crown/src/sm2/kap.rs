#![forbid(unsafe_code)]
//! SM2 key exchange (GB/T 32918.3-2016 / GM/T 0003.3).
//!
//! Both parties run the same computation over their own inputs
//! `(d, r, R = [r]G)` and the peer's `(P, R')`:
//!
//! * x̄ = 2^w + (x mod 2^w) with w = field_bits/2 - 1 (128 for SM2),
//! * t = (d + x̄·r) mod n,
//! * V = [t·h]P + [t·h·x̄']R' (h = 1, folded into t mod n),
//! * key = KDF(xV || yV || Z_initiator || Z_responder, klen) with the
//!   ANSI X9.63 KDF over SM3,
//! * confirmation tags: S1 = SM3(0x02 ‖ yV ‖ xV ‖ Z_A ‖ Z_B ‖ x1 ‖ y1 ‖
//!   x2 ‖ y2) and S2 = SM3(0x03 ‖ …) with A's ephemeral point as
//!   (x1, y1) and B's as (x2, y2) regardless of the computing side; the
//!   initiator verifies S1 and answers with S2.
//!
//! Z values are the SM2 signature ZA over each party's identity and
//! static public key ([`crate::sm2::Sm2PublicKey::compute_za`]). Public key
//! agreement operates over SM2-P-256 via [`KapInput`] and [`key_agree`];
//! the GB/T 32918.3-2016 worked example uses the example curve of
//! GB/T 32918.1-2016 annex A, covered by crate-internal tests.

use crate::error::{CryptoError, CryptoResult};
use crate::hash::sm3::sum_sm3;
use crate::internal::bn::Bn;
use crate::internal::ec::{coord32, Curve, Point};
use crate::kdf::{sskdf::x963_derive_hash, HashFactory};
use crate::sm2::{compute_za_on, sm2_curve, Sm2PrivateKey, Sm2PublicKey};

use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

fn sm3_factory() -> HashFactory {
    crate::envelope::EvpHash::new_sm3
}

/// One side's SM2 key-exchange inputs over SM2-P-256.
#[derive(Debug)]
pub struct KapInput<'a> {
    /// `true` for the initiator (A), `false` for the responder (B).
    pub is_initiator: bool,
    /// This party's static private key.
    pub static_key: &'a Sm2PrivateKey,
    /// This party's ephemeral private key.
    pub ephemeral_key: &'a Sm2PrivateKey,
    /// Peer's static public key.
    pub peer_static_key: &'a Sm2PublicKey,
    /// Peer's ephemeral public key.
    pub peer_ephemeral_key: &'a Sm2PublicKey,
    /// Own identity (used for the Z value).
    pub id: &'a [u8],
    /// Peer's identity.
    pub peer_id: &'a [u8],
}

/// Internal explicit-curve key-exchange inputs (used for GB/T annex A curve tests).
pub(crate) struct KapInputOn<'a> {
    pub curve: &'a Curve,
    pub is_initiator: bool,
    pub d: &'a Bn,
    pub static_pub: &'a Point,
    pub r: &'a Bn,
    pub ephemeral_pub: &'a Point,
    pub peer_static_pub: &'a Point,
    pub peer_ephemeral_pub: &'a Point,
    pub id: &'a [u8],
    pub peer_id: &'a [u8],
}

/// Derived key plus this side's confirmation tag.
pub struct KapOutput {
    /// The `klen`-byte shared key (zeroized on drop).
    key: Vec<u8>,
    /// Confirmation tag to send to the peer (S2 for the initiator,
    /// S1 for the responder).
    tag: Vec<u8>,
}

impl KapOutput {
    fn zeroize_secrets(&mut self) {
        self.key.zeroize();
    }

    /// The `klen`-byte derived shared key.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Confirmation tag to send to the peer (S2 for the initiator,
    /// S1 for the responder).
    pub fn tag(&self) -> &[u8] {
        &self.tag
    }
}

impl core::fmt::Debug for KapOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KapOutput")
            .field("key_len", &self.key.len())
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

impl Drop for KapOutput {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// x̄ = 2^w + (x mod 2^w) with w = 127 for the 256-bit curves: the low
/// 127 bits of the field element with bit 127 set.
fn reduce(x: &Bn, w: usize) -> Bn {
    debug_assert_eq!(w, 127);
    let bytes = coord32(x);
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[16..]);
    out[0] = (out[0] & 0x7f) | 0x80;
    Bn::from_be_bytes(&out)
}

/// SM2 key agreement over SM2-P-256. When `expected_peer_tag` is given (the
/// confirmation flow) the peer's tag is verified in constant time; mismatches
/// fail with [`CryptoError::AuthenticationFailed`].
pub fn key_agree(
    input: &KapInput<'_>,
    klen: usize,
    expected_peer_tag: Option<&[u8]>,
) -> CryptoResult<KapOutput> {
    let c = sm2_curve();
    let static_pub = input.static_key.public_key();
    let ephemeral_pub = input.ephemeral_key.public_key();
    key_agree_on(
        &KapInputOn {
            curve: &c,
            is_initiator: input.is_initiator,
            d: input.static_key.scalar(),
            static_pub: static_pub.point(),
            r: input.ephemeral_key.scalar(),
            ephemeral_pub: ephemeral_pub.point(),
            peer_static_pub: input.peer_static_key.point(),
            peer_ephemeral_pub: input.peer_ephemeral_key.point(),
            id: input.id,
            peer_id: input.peer_id,
        },
        klen,
        expected_peer_tag,
    )
}

/// SM2 key agreement on an explicit curve (used by the GB/T annex A tests).
pub(crate) fn key_agree_on(
    input: &KapInputOn<'_>,
    klen: usize,
    expected_peer_tag: Option<&[u8]>,
) -> CryptoResult<KapOutput> {
    let c = input.curve;
    let n = &c.n;
    // w = field_bits/2 - 1 (GB/T 32918.3 §6.1); 256-bit curves → 127.
    let w = 127usize;

    for p in [
        input.static_pub,
        input.ephemeral_pub,
        input.peer_static_pub,
        input.peer_ephemeral_pub,
    ] {
        if p.is_infinity() || !p.is_on_curve(c) {
            return Err(CryptoError::StrError("sm2: point not on curve"));
        }
    }

    // t = (d + x̄·r) mod n; U = [t]P_peer + [t·x̄']R_peer.
    let x_bar_self = reduce(&input.ephemeral_pub.x, w);
    let x_bar_peer = reduce(&input.peer_ephemeral_pub.x, w);
    let d = Zeroizing::new(input.d.mod_mul_odd_consttime(&Bn::one(), n)?);
    let r = Zeroizing::new(input.r.mod_mul_odd_consttime(&Bn::one(), n)?);
    let d_ok = d.ct_in_range_1_to(n);
    let r_ok = r.ct_in_range_1_to(n);
    if !d_ok || !r_ok {
        return Err(CryptoError::StrError("sm2: private key out of range"));
    }
    let x_bar_r = Zeroizing::new(x_bar_self.mod_mul_odd_consttime(&r, n)?);
    let t = Zeroizing::new(d.add_mod_consttime(&x_bar_r, n));
    if !t.ct_in_range_1_to(n) {
        return Err(CryptoError::StrError("sm2: shared point is infinity"));
    }
    let mut p1 = input.peer_static_pub.mul_with(c, &t);
    let k2 = Zeroizing::new(t.mod_mul_odd_consttime(&x_bar_peer, n)?);
    let mut p2 = input.peer_ephemeral_pub.mul_with(c, &k2);
    let mut u = p1.add_with(c, &p2);
    p1.x.zeroize();
    p1.y.zeroize();
    p2.x.zeroize();
    p2.y.zeroize();
    if u.is_infinity() {
        u.x.zeroize();
        u.y.zeroize();
        return Err(CryptoError::StrError("sm2: shared point is infinity"));
    }
    let xu = Zeroizing::new(coord32(&u.x));
    let yu = Zeroizing::new(coord32(&u.y));
    u.x.zeroize();
    u.y.zeroize();

    let za = compute_za_on(c, input.id, input.static_pub);
    let zb = compute_za_on(c, input.peer_id, input.peer_static_pub);
    let (z_first, z_second) = if input.is_initiator {
        (&za, &zb)
    } else {
        (&zb, &za)
    };

    // key = KDF(xU || yU || Z_initiator || Z_responder, klen).
    let mut z = Zeroizing::new(Vec::with_capacity(64 + za.len() + zb.len()));
    z.extend_from_slice(xu.as_slice());
    z.extend_from_slice(yu.as_slice());
    z.extend_from_slice(z_first);
    z.extend_from_slice(z_second);
    let mut key = Zeroizing::new(x963_derive_hash(sm3_factory(), &z, &[], klen)?);

    // Confirmation tags (fixed A/B roles for the ephemeral coordinates):
    // inner = SM3(xU || Z_A || Z_B || x1 || y1 || x2 || y2) where 1 = A's
    // ephemeral point and 2 = B's; S1 = SM3(0x02 || yU || inner),
    // S2 = SM3(0x03 || yU || inner).
    let (ra, rb) = if input.is_initiator {
        (input.ephemeral_pub, input.peer_ephemeral_pub)
    } else {
        (input.peer_ephemeral_pub, input.ephemeral_pub)
    };
    let mut inner_in = Zeroizing::new(Vec::with_capacity(32 + za.len() + zb.len() + 4 * 32));
    inner_in.extend_from_slice(xu.as_slice());
    // Always Z_A first, then Z_B, regardless of the computing side.
    inner_in.extend_from_slice(z_first);
    inner_in.extend_from_slice(z_second);
    inner_in.extend_from_slice(&coord32(&ra.x));
    inner_in.extend_from_slice(&coord32(&ra.y));
    inner_in.extend_from_slice(&coord32(&rb.x));
    inner_in.extend_from_slice(&coord32(&rb.y));
    let inner = Zeroizing::new(sum_sm3(&inner_in));

    let mut s1_in = Zeroizing::new(vec![0x02u8]);
    s1_in.extend_from_slice(yu.as_slice());
    s1_in.extend_from_slice(inner.as_slice());
    let s1 = Zeroizing::new(sum_sm3(&s1_in));

    let mut s2_in = Zeroizing::new(vec![0x03u8]);
    s2_in.extend_from_slice(yu.as_slice());
    s2_in.extend_from_slice(inner.as_slice());
    let s2 = Zeroizing::new(sum_sm3(&s2_in));

    let (tag, expected) = if input.is_initiator {
        (&s2[..], &s1[..])
    } else {
        (&s1[..], &s2[..])
    };
    if let Some(peer_tag) = expected_peer_tag {
        if !crate::utils::subtle::constant_time_eq(expected, peer_tag) {
            return Err(CryptoError::AuthenticationFailed);
        }
    }
    Ok(KapOutput {
        key: core::mem::take(&mut *key),
        tag: tag.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::internal::ec::mul_base;

    fn bn(s: &str) -> Bn {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        Bn::from_be_bytes(&bytes)
    }

    /// GB/T 32918.3-2016 appendix A example (values as used by
    /// BouncyCastle's SM2KeyExchangeTest).
    #[test]
    fn gbt32918_3_appendix_a() {
        let d_a = bn("6FCBA2EF9AE0AB902BC3BDE3FF915D44BA4CC78F88E2F8E7F8996D3B8CCEEDEE");
        let r_a = bn("83A2C9C8B96E5AF70BD480B472409A9A327257F1EBB73F5B073354B248668563");
        let d_b = bn("5E35D7D3F3C54DBAC72E61819E730B019A84208CA3A35E4C2E353DFCCB2A3B53");
        let r_b = bn("33FE21940342161C55619C4A0C060293D543C80AF19748CE176D83477DE71C80");
        let id_a = b"ALICE123@YAHOO.COM";
        let id_b = b"BILL456@YAHOO.COM";

        // The GB/T 32918.3-2016 worked example uses the annex A example
        // curve of GB/T 32918.1-2016.
        let c = example_curve();
        let p_a = mul_base(&c, &d_a);
        let p_b = mul_base(&c, &d_b);
        let r_a_pub = mul_base(&c, &r_a);
        let r_b_pub = mul_base(&c, &r_b);

        // Initiator verifies the responder's S1 tag and returns S2.
        let a = key_agree_on(
            &KapInputOn {
                curve: &c,
                is_initiator: true,
                d: &d_a,
                static_pub: &p_a,
                r: &r_a,
                ephemeral_pub: &r_a_pub,
                peer_static_pub: &p_b,
                peer_ephemeral_pub: &r_b_pub,
                id: id_a,
                peer_id: id_b,
            },
            16,
            Some(&hex(
                "284C8F198F141B502E81250F1581C7E9EEB4CA6990F9E02DF388B45471F5BC5C",
            )),
        )
        .unwrap();
        assert_eq!(a.key(), hex("55b0ac62a6b927ba23703832c853ded4"));
        assert_eq!(
            a.tag(),
            hex("23444DAF8ED7534366CB901C84B3BDBB63504F4065C1116C91A4C00697E6CF7A")
        );

        // Responder verifies the initiator's S2 tag and returns S1.
        let b = key_agree_on(
            &KapInputOn {
                curve: &c,
                is_initiator: false,
                d: &d_b,
                static_pub: &p_b,
                r: &r_b,
                ephemeral_pub: &r_b_pub,
                peer_static_pub: &p_a,
                peer_ephemeral_pub: &r_a_pub,
                id: id_b,
                peer_id: id_a,
            },
            16,
            Some(&hex(
                "23444DAF8ED7534366CB901C84B3BDBB63504F4065C1116C91A4C00697E6CF7A",
            )),
        )
        .unwrap();
        assert_eq!(b.key(), hex("55b0ac62a6b927ba23703832c853ded4"));
        assert_eq!(
            b.tag(),
            hex("284C8F198F141B502E81250F1581C7E9EEB4CA6990F9E02DF388B45471F5BC5C")
        );

        // A wrong expected tag fails.
        let mut bad = hex("284C8F198F141B502E81250F1581C7E9EEB4CA6990F9E02DF388B45471F5BC5C");
        bad[0] ^= 1;
        let res = key_agree_on(
            &KapInputOn {
                curve: &c,
                is_initiator: true,
                d: &d_a,
                static_pub: &p_a,
                r: &r_a,
                ephemeral_pub: &r_a_pub,
                peer_static_pub: &p_b,
                peer_ephemeral_pub: &r_b_pub,
                id: id_a,
                peer_id: id_b,
            },
            16,
            Some(&bad),
        );
        assert!(matches!(res, Err(CryptoError::AuthenticationFailed)));
    }

    fn example_curve() -> Curve {
        Curve::from_parts(
            bn("8542D69E4C044F18E8B92435BF6FF7DE457283915C45517D722EDB8B08F1DFC3"),
            bn("787968B4FA32C3FD2417842E73BBFEFF2F3C848B6831D7E0EC65228B3937E498"),
            bn("63E4C6D3B23B0C849CF84241484BFE48F61D59A5B16BA06E6E12D1DA27C5249A"),
            bn("421DEBD61B62EAB6746434EBC3CC315E32220B3BADD50BDC4C4E6C147FEDD43D"),
            bn("0680512BCBB42C07D47349D2153B70C4E5D7FDFCBFA36EA1A85841B9E46E09A2"),
            bn("8542D69E4C044F18E8B92435BF6FF7DD297720630485628D5AE74EE7C32E79B7"),
        )
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn key_agree_rejects_zero_t_and_out_of_range_scalars() {
        let c = crate::sm2::sm2_curve();
        let n = &c.n;

        let r_a = bn("83A2C9C8B96E5AF70BD480B472409A9A327257F1EBB73F5B073354B248668563");
        let r_a_pub = mul_base(&c, &r_a);
        let x_bar_a = reduce(&r_a_pub.x, 127);
        let x_bar_r_a = x_bar_a.modmul(&r_a, n);
        assert!(!x_bar_r_a.is_zero());

        // Construct d_a = n - (x_bar_a * r_a mod n) so t = (d_a + x_bar_a * r_a) mod n == 0.
        let d_a = n.sub(&x_bar_r_a).unwrap();
        assert!(!d_a.is_zero() && d_a.lt(n));
        let p_a = mul_base(&c, &d_a);

        let d_b = bn("5E35D7D3F3C54DBAC72E61819E730B019A84208CA3A35E4C2E353DFCCB2A3B53");
        let r_b = bn("33FE21940342161C55619C4A0C060293D543C80AF19748CE176D83477DE71C80");
        let p_b = mul_base(&c, &d_b);
        let r_b_pub = mul_base(&c, &r_b);

        // 1) Self t == 0 rejected before scalar multiplication.
        let res_self_zero_t = key_agree_on(
            &KapInputOn {
                curve: &c,
                is_initiator: true,
                d: &d_a,
                static_pub: &p_a,
                r: &r_a,
                ephemeral_pub: &r_a_pub,
                peer_static_pub: &p_b,
                peer_ephemeral_pub: &r_b_pub,
                id: b"alice",
                peer_id: b"bob",
            },
            32,
            None,
        );
        assert!(matches!(
            res_self_zero_t,
            Err(CryptoError::StrError("sm2: shared point is infinity"))
        ));

        // 2) Self t != 0, but peer's P_peer + [x_bar_peer]R_peer == O hits u.is_infinity().
        let x_bar_b = reduce(&r_b_pub.x, 127);
        assert!(!d_b.add(&x_bar_b.modmul(&r_b, n)).modulus(n).is_zero());
        let res_peer_inf = key_agree_on(
            &KapInputOn {
                curve: &c,
                is_initiator: false,
                d: &d_b,
                static_pub: &p_b,
                r: &r_b,
                ephemeral_pub: &r_b_pub,
                peer_static_pub: &p_a,
                peer_ephemeral_pub: &r_a_pub,
                id: b"bob",
                peer_id: b"alice",
            },
            32,
            None,
        );
        assert!(matches!(
            res_peer_inf,
            Err(CryptoError::StrError("sm2: shared point is infinity"))
        ));

        // 3) Point at infinity and off-curve point rejected with "sm2: point not on curve".
        let inf = Point::infinity();
        let off_curve = Point {
            x: p_b.x.clone(),
            y: p_b.y.add(&Bn::one()).modulus(&c.p),
            infinity: false,
        };
        for bad_pt in [&inf, &off_curve] {
            let err_pt = key_agree_on(
                &KapInputOn {
                    curve: &c,
                    is_initiator: true,
                    d: &d_b,
                    static_pub: &p_b,
                    r: &r_b,
                    ephemeral_pub: &r_b_pub,
                    peer_static_pub: bad_pt,
                    peer_ephemeral_pub: &r_b_pub,
                    id: b"bob",
                    peer_id: b"alice",
                },
                32,
                None,
            );
            assert!(matches!(
                err_pt,
                Err(CryptoError::StrError("sm2: point not on curve"))
            ));
        }

        // d or r congruent to 0 mod n (0, n, 2n) must be rejected.
        for bad in [Bn::zero(), n.clone(), n.add(n)] {
            let err_d = key_agree_on(
                &KapInputOn {
                    curve: &c,
                    is_initiator: true,
                    d: &bad,
                    static_pub: &p_a,
                    r: &r_a,
                    ephemeral_pub: &r_a_pub,
                    peer_static_pub: &p_b,
                    peer_ephemeral_pub: &r_b_pub,
                    id: b"alice",
                    peer_id: b"bob",
                },
                32,
                None,
            );
            assert!(matches!(
                err_d,
                Err(CryptoError::StrError("sm2: private key out of range"))
            ));

            let err_r = key_agree_on(
                &KapInputOn {
                    curve: &c,
                    is_initiator: true,
                    d: &d_a,
                    static_pub: &p_a,
                    r: &bad,
                    ephemeral_pub: &r_a_pub,
                    peer_static_pub: &p_b,
                    peer_ephemeral_pub: &r_b_pub,
                    id: b"alice",
                    peer_id: b"bob",
                },
                32,
                None,
            );
            assert!(matches!(
                err_r,
                Err(CryptoError::StrError("sm2: private key out of range"))
            ));
        }
    }

    #[test]
    fn key_agree_wraparound_and_unreduced_scalars() {
        let c = crate::sm2::sm2_curve();
        let n = &c.n;

        // Exercise all three regimes of add_mod_consttime for d + (x_bar * r mod n):
        //  - NoWrap:      sum < n               (carry = 0, borrow = 1)
        //  - WrapNoCarry: n <= sum < 2^256      (carry = 0, borrow = 0)
        //  - WrapCarry:   sum >= 2^256          (carry = 1, borrow = 1)
        let n_minus_1 = n.sub(&Bn::one()).unwrap();
        let n_minus_2 = n.sub(&Bn::from_u64(2)).unwrap();
        let x_bar_g = reduce(&c.gx, 127);
        let d_nowrap_max = n_minus_1.sub(&x_bar_g).unwrap();
        let d_wrap_nocarry = n.sub(&x_bar_g).unwrap().add(&Bn::one());

        #[derive(Clone, Copy)]
        enum AddRegime {
            NoWrap,
            WrapNoCarry,
            WrapCarry,
        }

        let cases = [
            (Bn::one(), Bn::one(), AddRegime::NoWrap),
            (d_nowrap_max, Bn::one(), AddRegime::NoWrap),
            (d_wrap_nocarry, Bn::one(), AddRegime::WrapNoCarry),
            (n_minus_1.clone(), n_minus_2.clone(), AddRegime::WrapCarry),
        ];

        for (d_a, r_a, regime) in cases {
            let d_b = n.sub(&Bn::from_u64(3)).unwrap();
            let r_b = n.sub(&Bn::from_u64(5)).unwrap();

            let p_a = mul_base(&c, &d_a);
            let r_a_pub = mul_base(&c, &r_a);
            let p_b = mul_base(&c, &d_b);
            let r_b_pub = mul_base(&c, &r_b);

            let x_bar_a = reduce(&r_a_pub.x, 127);
            let x_bar_r_a = x_bar_a.modmul(&r_a, n);
            let sum = d_a.add(&x_bar_r_a);
            match regime {
                AddRegime::NoWrap => assert!(sum.lt(n)),
                AddRegime::WrapNoCarry => {
                    assert!(!sum.lt(n) && sum.limbs.len() == n.limbs.len());
                }
                AddRegime::WrapCarry => {
                    assert!(sum.limbs.len() > n.limbs.len());
                }
            }

            // Independent GB/T 32918.3 spec oracle: U = [(t_a * t_b) mod n]G,
            // key = X9.63-KDF-SM3(xU || yU || Z_A || Z_B, 32).
            let t_a_ref = sum.modulus(n);
            let x_bar_b = reduce(&r_b_pub.x, 127);
            let t_b_ref = d_b.add(&x_bar_b.modmul(&r_b, n)).modulus(n);
            let u_ref = mul_base(&c, &t_a_ref.modmul(&t_b_ref, n));
            let za = compute_za_on(&c, b"alice", &p_a);
            let zb = compute_za_on(&c, b"bob", &p_b);
            let mut z_ref = Vec::with_capacity(64 + za.len() + zb.len());
            z_ref.extend_from_slice(&coord32(&u_ref.x));
            z_ref.extend_from_slice(&coord32(&u_ref.y));
            z_ref.extend_from_slice(&za);
            z_ref.extend_from_slice(&zb);
            let expected_key = x963_derive_hash(sm3_factory(), &z_ref, &[], 32).unwrap();

            // Responder computes key + S1.
            let b = key_agree_on(
                &KapInputOn {
                    curve: &c,
                    is_initiator: false,
                    d: &d_b,
                    static_pub: &p_b,
                    r: &r_b,
                    ephemeral_pub: &r_b_pub,
                    peer_static_pub: &p_a,
                    peer_ephemeral_pub: &r_a_pub,
                    id: b"bob",
                    peer_id: b"alice",
                },
                32,
                None,
            )
            .unwrap();
            assert_eq!(b.key(), expected_key.as_slice());

            // Initiator verifies S1 and outputs key + S2.
            let a = key_agree_on(
                &KapInputOn {
                    curve: &c,
                    is_initiator: true,
                    d: &d_a,
                    static_pub: &p_a,
                    r: &r_a,
                    ephemeral_pub: &r_a_pub,
                    peer_static_pub: &p_b,
                    peer_ephemeral_pub: &r_b_pub,
                    id: b"alice",
                    peer_id: b"bob",
                },
                32,
                Some(b.tag()),
            )
            .unwrap();
            assert_eq!(a.key(), expected_key.as_slice());

            // Responder verifies initiator's S2 tag.
            let b_verified = key_agree_on(
                &KapInputOn {
                    curve: &c,
                    is_initiator: false,
                    d: &d_b,
                    static_pub: &p_b,
                    r: &r_b,
                    ephemeral_pub: &r_b_pub,
                    peer_static_pub: &p_a,
                    peer_ephemeral_pub: &r_a_pub,
                    id: b"bob",
                    peer_id: b"alice",
                },
                32,
                Some(a.tag()),
            )
            .unwrap();
            assert_eq!(b_verified.key(), expected_key.as_slice());
            assert_eq!(b_verified.tag(), b.tag());

            // Unreduced scalars d_a + n and r_a + 2n must produce identical outputs.
            let d_a_unreduced = d_a.add(n);
            let r_a_unreduced = r_a.add(n).add(n);
            let a_unreduced = key_agree_on(
                &KapInputOn {
                    curve: &c,
                    is_initiator: true,
                    d: &d_a_unreduced,
                    static_pub: &p_a,
                    r: &r_a_unreduced,
                    ephemeral_pub: &r_a_pub,
                    peer_static_pub: &p_b,
                    peer_ephemeral_pub: &r_b_pub,
                    id: b"alice",
                    peer_id: b"bob",
                },
                32,
                Some(b.tag()),
            )
            .unwrap();
            assert_eq!(a_unreduced.key(), expected_key.as_slice());
            assert_eq!(a_unreduced.tag(), a.tag());
        }
    }

    #[test]
    fn sm2_p256_key_agree_roundtrip_and_redaction() {
        struct CounterRng(u64);
        impl crate::rng::CryptoRng for CounterRng {
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
                for b in out.iter_mut() {
                    self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (self.0 >> 33) as u8;
                }
                Ok(())
            }
        }
        let mut rng = CounterRng(0xCAFE_BABE_1234_5678);
        let a_static = Sm2PrivateKey::generate(&mut rng).unwrap();
        let a_eph = Sm2PrivateKey::generate(&mut rng).unwrap();
        let b_static = Sm2PrivateKey::generate(&mut rng).unwrap();
        let b_eph = Sm2PrivateKey::generate(&mut rng).unwrap();

        let a_static_pub = a_static.public_key();
        let a_eph_pub = a_eph.public_key();
        let b_static_pub = b_static.public_key();
        let b_eph_pub = b_eph.public_key();

        let resp = key_agree(
            &KapInput {
                is_initiator: false,
                static_key: &b_static,
                ephemeral_key: &b_eph,
                peer_static_key: &a_static_pub,
                peer_ephemeral_key: &a_eph_pub,
                id: b"bob",
                peer_id: b"alice",
            },
            32,
            None,
        )
        .unwrap();

        let init = key_agree(
            &KapInput {
                is_initiator: true,
                static_key: &a_static,
                ephemeral_key: &a_eph,
                peer_static_key: &b_static_pub,
                peer_ephemeral_key: &b_eph_pub,
                id: b"alice",
                peer_id: b"bob",
            },
            32,
            Some(resp.tag()),
        )
        .unwrap();
        assert_eq!(init.key(), resp.key());
        assert_eq!(init.key().len(), 32);

        let resp_confirmed = key_agree(
            &KapInput {
                is_initiator: false,
                static_key: &b_static,
                ephemeral_key: &b_eph,
                peer_static_key: &a_static_pub,
                peer_ephemeral_key: &a_eph_pub,
                id: b"bob",
                peer_id: b"alice",
            },
            32,
            Some(init.tag()),
        )
        .unwrap();
        assert_eq!(resp_confirmed.key(), init.key());

        let mut bad_tag = resp.tag().to_vec();
        bad_tag[0] ^= 0xff;
        assert_eq!(
            key_agree(
                &KapInput {
                    is_initiator: true,
                    static_key: &a_static,
                    ephemeral_key: &a_eph,
                    peer_static_key: &b_static_pub,
                    peer_ephemeral_key: &b_eph_pub,
                    id: b"alice",
                    peer_id: b"bob",
                },
                32,
                Some(&bad_tag),
            )
            .unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Redacted Debug does not leak key bytes, and Drop/zeroize_secrets clears key.
        assert!(core::mem::needs_drop::<KapOutput>());
        let mut out = init;
        let fmt = alloc::format!("{out:?}");
        assert_eq!(
            fmt,
            alloc::format!("KapOutput {{ key_len: 32, tag: {:?}, .. }}", out.tag())
        );
        assert!(out.key.iter().any(|&b| b != 0));
        out.zeroize_secrets();
        assert!(out.key.iter().all(|&b| b == 0));
    }
}
