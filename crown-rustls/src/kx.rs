use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crown::bn::Bn;
use crown::ec::{self, CurveId, Point};
use crown::ecdh;
use crown::rng::fill_os_random;
use crown::x25519;
use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved};
use zeroize::{Zeroize, Zeroizing};

/// Ephemeral ECDH on Curve25519 (RFC 7748).
pub static X25519: &dyn SupportedKxGroup = &X25519Group;

/// Ephemeral ECDH on secp256r1 (NIST P-256).
pub static SECP256R1: &dyn SupportedKxGroup = &EcdheGroup {
    name: NamedGroup::secp256r1,
    curve_id: CurveId::P256,
};

/// Ephemeral ECDH on secp384r1 (NIST P-384).
pub static SECP384R1: &dyn SupportedKxGroup = &EcdheGroup {
    name: NamedGroup::secp384r1,
    curve_id: CurveId::P384,
};

struct X25519Group;

impl fmt::Debug for X25519Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        NamedGroup::X25519.fmt(f)
    }
}

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut private = Zeroizing::new([0u8; x25519::PRIVATE_KEY_SIZE]);
        fill_os_random(&mut *private).map_err(|_| GetRandomFailed)?;
        let pub_key = x25519::public_from_private(&private);
        Ok(Box::new(X25519KeyExchange { private, pub_key }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct X25519KeyExchange {
    private: Zeroizing<[u8; x25519::PRIVATE_KEY_SIZE]>,
    pub_key: [u8; x25519::PUBLIC_KEY_SIZE],
}

impl ActiveKeyExchange for X25519KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer: &[u8; x25519::PUBLIC_KEY_SIZE] = peer_pub_key
            .try_into()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        let mut secret = x25519::x25519(&self.private, peer)
            .ok_or(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let out = SharedSecret::from(secret.as_slice());
        secret.zeroize();
        Ok(out)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct EcdheGroup {
    name: NamedGroup,
    curve_id: CurveId,
}

impl fmt::Debug for EcdheGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

impl SupportedKxGroup for EcdheGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let curve = ec::curve(self.curve_id);
        let private = sample_ec_scalar(&curve)?;
        let pub_key = ec::mul_base(&curve, &private).to_bytes_with(&curve);

        Ok(Box::new(EcdheKeyExchange {
            name: self.name,
            curve_id: self.curve_id,
            private,
            pub_key,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }
}

struct EcdheKeyExchange {
    name: NamedGroup,
    curve_id: CurveId,
    private: Zeroizing<Bn>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for EcdheKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer_point = parse_uncompressed_ec_point(self.curve_id, peer_pub_key)
            .ok_or(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        let secret = ecdh::agree(self.curve_id, &self.private, &peer_point)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

fn sample_ec_scalar(curve: &ec::Curve) -> Result<Zeroizing<Bn>, Error> {
    let buf_len = ec::field_bytes(curve);
    let n_bits = curve.n.bit_len();
    let excess_bits = buf_len * 8 - n_bits;
    let mut buf = Zeroizing::new(vec![0u8; buf_len]);

    for _ in 0..128 {
        fill_os_random(&mut buf).map_err(|_| GetRandomFailed)?;
        if excess_bits > 0 {
            buf[0] &= 0xffu8 >> excess_bits;
        }
        let candidate = Zeroizing::new(Bn::from_be_bytes(&buf));
        if !candidate.is_zero() && candidate.lt(&curve.n) {
            return Ok(candidate);
        }
    }

    Err(GetRandomFailed.into())
}

/// Parse an uncompressed SEC1 point (`0x04 || x || y`) and strictly verify
/// canonical field coordinates (`x < p`, `y < p`), curve membership, and
/// non-infinity (RFC 8446 Section 4.2.8.2).
pub(crate) fn parse_uncompressed_ec_point(curve_id: CurveId, bytes: &[u8]) -> Option<Point> {
    let curve = ec::curve(curve_id);
    let n = ec::field_bytes(&curve);
    if bytes.len() != 1 + 2 * n || bytes[0] != 0x04 {
        return None;
    }

    let x = Bn::from_be_bytes(&bytes[1..1 + n]);
    let y = Bn::from_be_bytes(&bytes[1 + n..]);
    if !x.lt(&curve.p) || !y.lt(&curve.p) {
        return None;
    }

    let point = Point {
        x,
        y,
        infinity: false,
    };
    if !point.is_on_curve(&curve) {
        return None;
    }

    Some(point)
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn kx_group_debug_names_and_roundtrips() {
        assert_eq!(format!("{X25519:?}"), "X25519");
        assert_eq!(format!("{SECP256R1:?}"), "secp256r1");
        assert_eq!(format!("{SECP384R1:?}"), "secp384r1");

        for (group, pub_len, secret_len) in
            [(X25519, 32, 32), (SECP256R1, 65, 32), (SECP384R1, 97, 48)]
        {
            let client = group.start().unwrap();
            assert_eq!(client.pub_key().len(), pub_len);
            let server = group.start_and_complete(client.pub_key()).unwrap();
            assert_eq!(server.pub_key.len(), pub_len);
            assert_eq!(server.secret.secret_bytes().len(), secret_len);
            let client_ss = client.complete(&server.pub_key).unwrap();
            assert_eq!(client_ss.secret_bytes(), server.secret.secret_bytes());
        }
    }

    #[test]
    fn x25519_rejects_low_order_and_wrong_length() {
        const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

        // RFC 7748 Section 6.1 low-order points (0, 1, order-8) + wrong lengths.
        let mut one = [0u8; 32];
        one[0] = 1;
        let order8: [u8; 32] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        for bad in [&[][..], &[0u8; 32], &one, &order8, &[1u8; 31], &[1u8; 33]] {
            assert_eq!(X25519.start().unwrap().complete(bad).err(), Some(INVALID));
        }
    }

    #[test]
    fn ecdhe_rejects_infinity_off_curve_compressed_and_non_canonical() {
        const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

        for (group, curve_id) in [(SECP256R1, CurveId::P256), (SECP384R1, CurveId::P384)] {
            let curve = ec::curve(curve_id);
            let n = ec::field_bytes(&curve);

            // Empty and infinity encodings
            assert_eq!(group.start().unwrap().complete(&[]).err(), Some(INVALID));
            assert_eq!(
                group.start().unwrap().complete(&[0x00]).err(),
                Some(INVALID)
            );

            // Actual compressed SEC1 point (1 + n bytes) must be rejected in TLS 1.3 ECDHE.
            let valid_pub = group.start().unwrap().pub_key().to_vec();
            let mut compressed = alloc::vec![if valid_pub.last().unwrap() & 1 == 1 {
                0x03
            } else {
                0x02
            }];
            compressed.extend_from_slice(&valid_pub[1..1 + n]);
            assert_eq!(
                group.start().unwrap().complete(&compressed).err(),
                Some(INVALID)
            );

            // Wrong prefix at uncompressed length
            let mut bad_prefix = valid_pub.clone();
            bad_prefix[0] = 0x02;
            assert_eq!(
                group.start().unwrap().complete(&bad_prefix).err(),
                Some(INVALID)
            );

            // Off-curve point (flip last bit of y)
            let mut off_curve = valid_pub;
            *off_curve.last_mut().unwrap() ^= 0x01;
            assert_eq!(
                group.start().unwrap().complete(&off_curve).err(),
                Some(INVALID)
            );

            // True non-canonical coordinate: find a valid curve point (x, y) with small x
            // so x + p fits in `n` bytes AND (x + p mod p, y) IS on the curve.
            let mut exp = curve.p.add(&Bn::one());
            exp.shr1();
            exp.shr1();
            let (x_small, y_valid) = (1u64..128)
                .find_map(|xv| {
                    let x = Bn::from_u64(xv);
                    let rhs = x
                        .modmul(&x, &curve.p)
                        .modmul(&x, &curve.p)
                        .add(&curve.a.modmul(&x, &curve.p))
                        .add(&curve.b)
                        .modulus(&curve.p);
                    let y = rhs.mod_pow(&exp, &curve.p).ok()?;
                    (y.modmul(&y, &curve.p) == rhs).then_some((x, y))
                })
                .expect("curve has a small-x point");

            let x_plus_p = x_small.add(&curve.p);
            let mut non_canonical = alloc::vec![0x04];
            non_canonical.extend_from_slice(&x_plus_p.to_be_bytes_padded(n).unwrap());
            non_canonical.extend_from_slice(&y_valid.to_be_bytes_padded(n).unwrap());
            assert_eq!(
                group.start().unwrap().complete(&non_canonical).err(),
                Some(INVALID)
            );
        }
    }
}
