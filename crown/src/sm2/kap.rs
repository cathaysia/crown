//! SM2 key exchange (GB/T 32918.3-2016 / GM/T 0003.3).
//!
//! Both parties run the same computation over their own inputs
//! `(d, r, R = [r]G)` and the peer's `(P, R')`:
//!
//! * x̄ = 2^w + (x mod 2^w) with w = field_bits/2 - 1 (127 for SM2),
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
//! agreement operates over SM2-P-256 via [`KapInput`], [`key_agree`], and the
//! zero-allocation [`key_agree_into`].

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::Hash;
use crate::internal::ec::field::{self, AffinePoint, Limbs, StaticCurve};
use crate::sm2::{compute_za_on, Sm2PrivateKey, Sm2PublicKey};

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Maximum KDF output length accepted (matches SP 800-56C / X9.63 limit).
const MAX_KDF_LEN: usize = 1 << 30;

/// Maximum stack-backed [`KapOutput`] key length when `feature = "alloc"` is
/// disabled; use [`key_agree_into`] for larger buffers without `alloc`.
#[cfg(not(feature = "alloc"))]
const MAX_STACK_KAP_KEY_LEN: usize = 128;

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

/// Internal explicit-curve key-exchange inputs (used for SM2-P-256 and GB/T annex A tests).
pub(crate) struct KapInputOn<'a> {
    pub curve: &'a StaticCurve,
    pub is_initiator: bool,
    pub d: &'a Limbs,
    pub static_pub: &'a AffinePoint,
    pub r: &'a Limbs,
    pub ephemeral_pub: &'a AffinePoint,
    pub peer_static_pub: &'a AffinePoint,
    pub peer_ephemeral_pub: &'a AffinePoint,
    pub id: &'a [u8],
    pub peer_id: &'a [u8],
}

/// Derived key plus this side's confirmation tag.
pub struct KapOutput {
    #[cfg(feature = "alloc")]
    key: Vec<u8>,
    #[cfg(not(feature = "alloc"))]
    key: [u8; MAX_STACK_KAP_KEY_LEN],
    #[cfg(not(feature = "alloc"))]
    key_len: usize,
    /// Confirmation tag to send to the peer (S2 for the initiator,
    /// S1 for the responder).
    tag: [u8; 32],
}

impl KapOutput {
    fn zeroize_secrets(&mut self) {
        self.key.zeroize();
        #[cfg(not(feature = "alloc"))]
        self.key_len.zeroize();
    }

    /// The `klen`-byte derived shared key.
    pub fn key(&self) -> &[u8] {
        #[cfg(feature = "alloc")]
        {
            &self.key
        }
        #[cfg(not(feature = "alloc"))]
        {
            &self.key[..self.key_len]
        }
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
            .field("key_len", &self.key().len())
            .field("tag", &self.tag())
            .finish_non_exhaustive()
    }
}

impl Drop for KapOutput {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl PartialEq for KapOutput {
    fn eq(&self, other: &Self) -> bool {
        let key_eq = crate::utils::subtle::constant_time_eq(self.key(), other.key());
        let tag_eq = crate::utils::subtle::constant_time_eq(&self.tag, &other.tag);
        key_eq & tag_eq
    }
}

impl Eq for KapOutput {}

/// x̄ = 2^w + (x mod 2^w) with w = 127 for 256-bit curves: the low 127 bits
/// of `x` with bit 127 forced to 1.
#[inline]
fn reduce_x_bar(x: &Limbs) -> Limbs {
    let mut out = field::limbs_zero();
    out[0] = x[0];
    out[1] = (x[1] & 0x7fff_ffff_ffff_ffff) | 0x8000_0000_0000_0000;
    out
}

/// Streaming pure-stack ANSI X9.63 KDF with SM3 (`H(secret || counter)`).
fn sm3_x963_kdf_into(secret: &[u8], out: &mut [u8]) -> CryptoResult<()> {
    if out.is_empty() || out.len() > MAX_KDF_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut counter = 1u32;
    let mut off = 0usize;
    while off < out.len() {
        let mut h = crate::hash::sm3::new_sm3();
        h.update(secret);
        h.update(&counter.to_be_bytes());
        let block = Zeroizing::new(h.finalize());
        let take = (out.len() - off).min(block.len());
        out[off..off + take].copy_from_slice(&block[..take]);
        off += take;
        counter = counter.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
    }
    Ok(())
}

/// Zero-allocation SM2 key agreement over SM2-P-256, writing the derived key
/// into `out_key` and returning this side's 32-byte confirmation tag.
///
/// When `expected_peer_tag` is provided, the peer's tag is verified in constant
/// time; mismatches scrub `out_key` and return [`CryptoError::AuthenticationFailed`].
pub fn key_agree_into(
    input: &KapInput<'_>,
    out_key: &mut [u8],
    expected_peer_tag: Option<&[u8]>,
) -> CryptoResult<[u8; 32]> {
    let static_pub = input.static_key.public_key();
    let ephemeral_pub = input.ephemeral_key.public_key();
    key_agree_on_into(
        &KapInputOn {
            curve: &field::SM2,
            is_initiator: input.is_initiator,
            d: input.static_key.scalar_limbs(),
            static_pub: static_pub.affine_point(),
            r: input.ephemeral_key.scalar_limbs(),
            ephemeral_pub: ephemeral_pub.affine_point(),
            peer_static_pub: input.peer_static_key.affine_point(),
            peer_ephemeral_pub: input.peer_ephemeral_key.affine_point(),
            id: input.id,
            peer_id: input.peer_id,
        },
        out_key,
        expected_peer_tag,
    )
}

/// SM2 key agreement over SM2-P-256. When `expected_peer_tag` is given (the
/// confirmation flow) the peer's tag is verified in constant time; mismatches
/// fail with [`CryptoError::AuthenticationFailed`].
///
/// Without `feature = "alloc"`, supports `1 <= klen <= 128` on the stack
/// (returning [`CryptoError::BufferTooSmall`] for larger `klen`; use
/// [`key_agree_into`] for arbitrary caller-supplied buffers).
pub fn key_agree(
    input: &KapInput<'_>,
    klen: usize,
    expected_peer_tag: Option<&[u8]>,
) -> CryptoResult<KapOutput> {
    if klen == 0 || klen > MAX_KDF_LEN {
        return Err(CryptoError::InvalidLength);
    }
    #[cfg(feature = "alloc")]
    {
        let mut key = Zeroizing::new(vec![0u8; klen]);
        let tag = key_agree_into(input, &mut key, expected_peer_tag)?;
        Ok(KapOutput {
            key: core::mem::take(&mut *key),
            tag,
        })
    }
    #[cfg(not(feature = "alloc"))]
    {
        if klen > MAX_STACK_KAP_KEY_LEN {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut key = Zeroizing::new([0u8; MAX_STACK_KAP_KEY_LEN]);
        let tag = key_agree_into(input, &mut key[..klen], expected_peer_tag)?;
        let out = KapOutput {
            key: *key,
            key_len: klen,
            tag,
        };
        Ok(out)
    }
}

/// Pure-stack SM2 key agreement on an explicit [`StaticCurve`].
pub(crate) fn key_agree_on_into(
    input: &KapInputOn<'_>,
    out_key: &mut [u8],
    expected_peer_tag: Option<&[u8]>,
) -> CryptoResult<[u8; 32]> {
    if out_key.is_empty() || out_key.len() > MAX_KDF_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let c = input.curve;
    let ns = c.scalar.limbs;

    for p in [
        input.static_pub,
        input.ephemeral_pub,
        input.peer_static_pub,
        input.peer_ephemeral_pub,
    ] {
        if p.is_infinity() || !field::is_on_curve(c, p) {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::PointNotOnCurve,
            ));
        }
    }

    // t = (d + x̄·r) mod n; U = [t]P_peer + [t·x̄']R_peer.
    let x_bar_self = reduce_x_bar(&input.ephemeral_pub.x);
    let x_bar_peer = reduce_x_bar(&input.peer_ephemeral_pub.x);

    let mut d = field::sc_reduce_limbs(input.d, &c.scalar);
    let mut r = field::sc_reduce_limbs(input.r, &c.scalar);
    let d_ok = field::limbs_in_range_1_to(&d, &c.scalar.m, ns);
    let r_ok = field::limbs_in_range_1_to(&r, &c.scalar.m, ns);
    if !bool::from(d_ok & r_ok) {
        d.zeroize();
        r.zeroize();
        return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
    }

    let mut x_bar_r = field::sc_mul(&x_bar_self, &r, c);
    let mut t = field::sc_add(&d, &x_bar_r, c);
    d.zeroize();
    r.zeroize();
    x_bar_r.zeroize();
    if !bool::from(field::limbs_in_range_1_to(&t, &c.scalar.m, ns)) {
        t.zeroize();
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidValue,
        ));
    }

    let mut p1 = field::scalar_mul(c, input.peer_static_pub, &t);
    let mut k2 = field::sc_mul(&t, &x_bar_peer, c);
    t.zeroize();
    let mut p2 = field::scalar_mul(c, input.peer_ephemeral_pub, &k2);
    k2.zeroize();
    let mut u = field::point_add_affine(c, &p1, &p2);
    p1.zeroize();
    p2.zeroize();
    if u.is_infinity() {
        u.zeroize();
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidValue,
        ));
    }

    let mut xu = Zeroizing::new([0u8; 32]);
    let mut yu = Zeroizing::new([0u8; 32]);
    field::to_be_bytes_padded(&u.x, &mut *xu);
    field::to_be_bytes_padded(&u.y, &mut *yu);
    u.zeroize();

    let za = compute_za_on(c, input.id, input.static_pub)?;
    let zb = compute_za_on(c, input.peer_id, input.peer_static_pub)?;
    let (z_first, z_second) = if input.is_initiator {
        (&za, &zb)
    } else {
        (&zb, &za)
    };

    // Confirmation tags (fixed A/B roles for the ephemeral coordinates):
    // inner = SM3(xU || Z_A || Z_B || x1 || y1 || x2 || y2)
    // S1 = SM3(0x02 || yU || inner), S2 = SM3(0x03 || yU || inner).
    let (ra, rb) = if input.is_initiator {
        (input.ephemeral_pub, input.peer_ephemeral_pub)
    } else {
        (input.peer_ephemeral_pub, input.ephemeral_pub)
    };
    let mut inner_hash = crate::hash::sm3::new_sm3();
    inner_hash.update(&*xu);
    inner_hash.update(z_first);
    inner_hash.update(z_second);
    let mut coord = [0u8; 32];
    for val in [&ra.x, &ra.y, &rb.x, &rb.y] {
        field::to_be_bytes_padded(val, &mut coord);
        inner_hash.update(&coord);
    }
    let inner = Zeroizing::new(inner_hash.finalize());

    let mut s1_hash = crate::hash::sm3::new_sm3();
    s1_hash.update(&[0x02u8]);
    s1_hash.update(&*yu);
    s1_hash.update(&*inner);
    let s1 = Zeroizing::new(s1_hash.finalize());

    let mut s2_hash = crate::hash::sm3::new_sm3();
    s2_hash.update(&[0x03u8]);
    s2_hash.update(&*yu);
    s2_hash.update(&*inner);
    let s2 = Zeroizing::new(s2_hash.finalize());

    let (tag, expected) = if input.is_initiator {
        (*s2, &s1[..])
    } else {
        (*s1, &s2[..])
    };
    if let Some(peer_tag) = expected_peer_tag {
        if !crate::utils::subtle::constant_time_eq(expected, peer_tag) {
            out_key.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }
    }

    // key = KDF(xU || yU || Z_initiator || Z_responder, out_key.len()).
    let mut z = Zeroizing::new([0u8; 128]);
    z[0..32].copy_from_slice(&*xu);
    z[32..64].copy_from_slice(&*yu);
    z[64..96].copy_from_slice(z_first);
    z[96..128].copy_from_slice(z_second);
    sm3_x963_kdf_into(&*z, out_key)?;

    Ok(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_stack(s: &str, out: &mut [u8]) -> usize {
        let mut nibble = None;
        let mut pos = 0;
        for b in s.bytes() {
            let val = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => continue,
            };
            if let Some(hi) = nibble.take() {
                out[pos] = (hi << 4) | val;
                pos += 1;
            } else {
                nibble = Some(val);
            }
        }
        assert!(nibble.is_none());
        pos
    }

    fn limbs_hex(s: &str) -> Limbs {
        let mut buf = [0u8; 32];
        let n = decode_hex_stack(s, &mut buf);
        field::from_be_bytes(&buf[..n], 32)
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        assert_eq!(decode_hex_stack(s, &mut out), 32);
        out
    }

    fn hex16(s: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        assert_eq!(decode_hex_stack(s, &mut out), 16);
        out
    }

    /// GB/T 32918.3-2016 appendix A example (values as used by
    /// BouncyCastle's SM2KeyExchangeTest).
    #[test]
    fn gbt32918_3_appendix_a() {
        let d_a = limbs_hex("6FCBA2EF9AE0AB902BC3BDE3FF915D44BA4CC78F88E2F8E7F8996D3B8CCEEDEE");
        let r_a = limbs_hex("83A2C9C8B96E5AF70BD480B472409A9A327257F1EBB73F5B073354B248668563");
        let d_b = limbs_hex("5E35D7D3F3C54DBAC72E61819E730B019A84208CA3A35E4C2E353DFCCB2A3B53");
        let r_b = limbs_hex("33FE21940342161C55619C4A0C060293D543C80AF19748CE176D83477DE71C80");
        let id_a = b"ALICE123@YAHOO.COM";
        let id_b = b"BILL456@YAHOO.COM";

        let c = &field::GBT_EXAMPLE_CURVE;
        let p_a = field::scalar_mul_base(c, &d_a);
        let p_b = field::scalar_mul_base(c, &d_b);
        let r_a_pub = field::scalar_mul_base(c, &r_a);
        let r_b_pub = field::scalar_mul_base(c, &r_b);

        let expect_s1 = hex32("284C8F198F141B502E81250F1581C7E9EEB4CA6990F9E02DF388B45471F5BC5C");
        let expect_s2 = hex32("23444DAF8ED7534366CB901C84B3BDBB63504F4065C1116C91A4C00697E6CF7A");
        let expect_key = hex16("55b0ac62a6b927ba23703832c853ded4");

        // Initiator verifies responder's S1 tag and returns S2.
        let mut key_a = [0u8; 16];
        let tag_a = key_agree_on_into(
            &KapInputOn {
                curve: c,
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
            &mut key_a,
            Some(&expect_s1),
        )
        .unwrap();
        assert_eq!(key_a, expect_key);
        assert_eq!(tag_a, expect_s2);

        // Responder verifies initiator's S2 tag and returns S1.
        let mut key_b = [0u8; 16];
        let tag_b = key_agree_on_into(
            &KapInputOn {
                curve: c,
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
            &mut key_b,
            Some(&expect_s2),
        )
        .unwrap();
        assert_eq!(key_b, expect_key);
        assert_eq!(tag_b, expect_s1);

        // A wrong expected tag fails and scrubs `out_key`.
        let mut bad = expect_s1;
        bad[0] ^= 1;
        let mut key_bad = [0xAAu8; 16];
        let res = key_agree_on_into(
            &KapInputOn {
                curve: c,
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
            &mut key_bad,
            Some(&bad),
        );
        assert_eq!(res, Err(CryptoError::AuthenticationFailed));
        assert_eq!(key_bad, [0u8; 16]);
    }

    #[test]
    fn key_agree_rejects_zero_t_and_out_of_range_scalars() {
        let c = &field::SM2;
        let ns = c.scalar.limbs;

        let r_a = limbs_hex("83A2C9C8B96E5AF70BD480B472409A9A327257F1EBB73F5B073354B248668563");
        let r_a_pub = field::scalar_mul_base(c, &r_a);
        let x_bar_a = reduce_x_bar(&r_a_pub.x);
        let x_bar_r_a = field::sc_mul(&x_bar_a, &r_a, c);
        assert!(!bool::from(field::limbs_is_zero(&x_bar_r_a, ns)));

        // Construct d_a = n - (x_bar_a * r_a mod n) so t = (d_a + x_bar_a * r_a) mod n == 0.
        let d_a = field::sc_sub(&field::limbs_zero(), &x_bar_r_a, c);
        assert!(bool::from(field::limbs_in_range_1_to(
            &d_a,
            &c.scalar.m,
            ns
        )));
        let p_a = field::scalar_mul_base(c, &d_a);

        let d_b = limbs_hex("5E35D7D3F3C54DBAC72E61819E730B019A84208CA3A35E4C2E353DFCCB2A3B53");
        let r_b = limbs_hex("33FE21940342161C55619C4A0C060293D543C80AF19748CE176D83477DE71C80");
        let p_b = field::scalar_mul_base(c, &d_b);
        let r_b_pub = field::scalar_mul_base(c, &r_b);

        let mut out = [0u8; 32];

        // 1) Self t == 0 rejected before scalar multiplication.
        assert_eq!(
            key_agree_on_into(
                &KapInputOn {
                    curve: c,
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
                &mut out,
                None,
            ),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );

        // 2) Self t != 0, but peer's P_peer + [x_bar_peer]R_peer == O hits u.is_infinity().
        assert_eq!(
            key_agree_on_into(
                &KapInputOn {
                    curve: c,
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
                &mut out,
                None,
            ),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );

        // 3) Point at infinity and off-curve point rejected with InvalidKey.
        let inf = AffinePoint::infinity();
        let off_curve = AffinePoint {
            x: p_b.x,
            y: field::mod_add(&p_b.y, &field::limbs_one(), &c.field.m, c.field.limbs),
            infinity: false,
        };
        for bad_pt in [&inf, &off_curve] {
            assert_eq!(
                key_agree_on_into(
                    &KapInputOn {
                        curve: c,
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
                    &mut out,
                    None,
                ),
                Err(CryptoError::InvalidKey(
                    crate::error::KeyError::PointNotOnCurve
                ))
            );
        }

        // 4) d or r congruent to 0 mod n (0, n) rejected.
        for bad in [field::limbs_zero(), c.scalar.m] {
            assert_eq!(
                key_agree_on_into(
                    &KapInputOn {
                        curve: c,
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
                    &mut out,
                    None,
                ),
                Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange))
            );
            assert_eq!(
                key_agree_on_into(
                    &KapInputOn {
                        curve: c,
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
                    &mut out,
                    None,
                ),
                Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange))
            );
        }
    }

    #[test]
    fn key_agree_wraparound_cases() {
        let c = &field::SM2;
        let one = field::limbs_one();
        let mut two = field::limbs_zero();
        two[0] = 2;
        let mut three = field::limbs_zero();
        three[0] = 3;
        let mut five = field::limbs_zero();
        five[0] = 5;

        let n_minus_1 = field::sc_sub(&field::limbs_zero(), &one, c);
        let n_minus_2 = field::sc_sub(&field::limbs_zero(), &two, c);
        let x_bar_g = reduce_x_bar(&c.gx);
        let d_nowrap_max = field::sc_sub(&n_minus_1, &x_bar_g, c);
        let d_wrap_nocarry =
            field::sc_add(&field::sc_sub(&field::limbs_zero(), &x_bar_g, c), &one, c);

        let cases = [
            (one, one),
            (d_nowrap_max, one),
            (d_wrap_nocarry, one),
            (n_minus_1, n_minus_2),
        ];

        for (d_a, r_a) in cases {
            let d_b = field::sc_sub(&field::limbs_zero(), &three, c);
            let r_b = field::sc_sub(&field::limbs_zero(), &five, c);

            let p_a = field::scalar_mul_base(c, &d_a);
            let r_a_pub = field::scalar_mul_base(c, &r_a);
            let p_b = field::scalar_mul_base(c, &d_b);
            let r_b_pub = field::scalar_mul_base(c, &r_b);

            // Independent GB/T 32918.3 spec oracle: U = [(t_a * t_b) mod n]G.
            let x_bar_a = reduce_x_bar(&r_a_pub.x);
            let t_a_ref = field::sc_add(&d_a, &field::sc_mul(&x_bar_a, &r_a, c), c);
            let x_bar_b = reduce_x_bar(&r_b_pub.x);
            let t_b_ref = field::sc_add(&d_b, &field::sc_mul(&x_bar_b, &r_b, c), c);
            let u_ref = field::scalar_mul_base(c, &field::sc_mul(&t_a_ref, &t_b_ref, c));
            let za = compute_za_on(c, b"alice", &p_a).unwrap();
            let zb = compute_za_on(c, b"bob", &p_b).unwrap();
            let mut z_ref = [0u8; 128];
            field::to_be_bytes_padded(&u_ref.x, &mut z_ref[0..32]);
            field::to_be_bytes_padded(&u_ref.y, &mut z_ref[32..64]);
            z_ref[64..96].copy_from_slice(&za);
            z_ref[96..128].copy_from_slice(&zb);
            let mut expected_key = [0u8; 32];
            sm3_x963_kdf_into(&z_ref, &mut expected_key).unwrap();

            let mut key_b = [0u8; 32];
            let tag_b = key_agree_on_into(
                &KapInputOn {
                    curve: c,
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
                &mut key_b,
                None,
            )
            .unwrap();
            assert_eq!(key_b, expected_key);

            let mut key_a = [0u8; 32];
            let tag_a = key_agree_on_into(
                &KapInputOn {
                    curve: c,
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
                &mut key_a,
                Some(&tag_b),
            )
            .unwrap();
            assert_eq!(key_a, expected_key);

            let mut key_b2 = [0u8; 32];
            let tag_b2 = key_agree_on_into(
                &KapInputOn {
                    curve: c,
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
                &mut key_b2,
                Some(&tag_a),
            )
            .unwrap();
            assert_eq!(key_b2, expected_key);
            assert_eq!(tag_b2, tag_b);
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

        // Zero-alloc `key_agree_into` produces identical key and tag.
        let mut init_stack_key = [0u8; 32];
        let init_stack_tag = key_agree_into(
            &KapInput {
                is_initiator: true,
                static_key: &a_static,
                ephemeral_key: &a_eph,
                peer_static_key: &b_static_pub,
                peer_ephemeral_key: &b_eph_pub,
                id: b"alice",
                peer_id: b"bob",
            },
            &mut init_stack_key,
            Some(resp.tag()),
        )
        .unwrap();
        assert_eq!(&init_stack_key[..], init.key());
        assert_eq!(&init_stack_tag[..], init.tag());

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
        assert_eq!(resp, resp_confirmed);
        assert_ne!(init, resp);

        let mut bad_tag = [0u8; 32];
        bad_tag.copy_from_slice(resp.tag());
        bad_tag[0] ^= 0xff;
        let input = KapInput {
            is_initiator: true,
            static_key: &a_static,
            ephemeral_key: &a_eph,
            peer_static_key: &b_static_pub,
            peer_ephemeral_key: &b_eph_pub,
            id: b"alice",
            peer_id: b"bob",
        };
        assert_eq!(
            key_agree(&input, 32, Some(&bad_tag)).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Boundary key-length errors.
        assert_eq!(
            key_agree(&input, 0, None).err(),
            Some(CryptoError::InvalidLength)
        );
        assert_eq!(
            key_agree_into(&input, &mut [], None),
            Err(CryptoError::InvalidLength)
        );
        #[cfg(not(feature = "alloc"))]
        {
            let max_out = key_agree(&input, MAX_STACK_KAP_KEY_LEN, None).unwrap();
            assert_eq!(max_out.key().len(), MAX_STACK_KAP_KEY_LEN);
            assert_eq!(&max_out.key()[..32], init.key());
            assert_eq!(max_out.tag(), init.tag());
            assert_eq!(
                key_agree(&input, MAX_STACK_KAP_KEY_LEN + 1, None).err(),
                Some(CryptoError::BufferTooSmall)
            );
        }

        assert!(core::mem::needs_drop::<KapOutput>());
        let mut out = init;
        #[cfg(feature = "alloc")]
        {
            let fmt = alloc::format!("{out:?}");
            assert_eq!(
                fmt,
                alloc::format!("KapOutput {{ key_len: 32, tag: {:?}, .. }}", out.tag())
            );
        }
        assert!(out.key().iter().any(|&b| b != 0));
        out.zeroize_secrets();
        assert!(out.key.iter().all(|&b| b == 0));
        #[cfg(not(feature = "alloc"))]
        {
            assert_eq!(out.key_len, 0);
            assert!(out.key().is_empty());
        }
    }
}
