use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crown::ecdh::{CurveId, EcdhPrivateKey, EcdhPublicKey};
use crown::rng::OsRng;
use crown::x25519::{X25519PrivateKey, X25519PublicKey};
use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved};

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

/// Ephemeral ECDH on secp521r1 (NIST P-521).
pub static SECP521R1: &dyn SupportedKxGroup = &EcdheGroup {
    name: NamedGroup::secp521r1,
    curve_id: CurveId::P521,
};

struct X25519Group;

impl fmt::Debug for X25519Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        NamedGroup::X25519.fmt(f)
    }
}

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let private = X25519PrivateKey::generate(&mut OsRng).map_err(|_| GetRandomFailed)?;
        let pub_key = private.public_key();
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
    private: X25519PrivateKey,
    pub_key: X25519PublicKey,
}

impl ActiveKeyExchange for X25519KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer = X25519PublicKey::from_slice(peer_pub_key)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let secret = self
            .private
            .diffie_hellman(&peer)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_bytes()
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
        let private =
            EcdhPrivateKey::generate(self.curve_id, &mut OsRng).map_err(|_| GetRandomFailed)?;
        let pub_key = private.public_key().to_sec1_bytes();

        Ok(Box::new(EcdheKeyExchange {
            name: self.name,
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
    private: EcdhPrivateKey,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for EcdheKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let curve = self.private.curve();
        // RFC 8446 §4.2.8.2: TLS ECDHE key shares MUST use uncompressed point
        // representation (`0x04 || X || Y`) and reject compressed encodings.
        if peer_pub_key.len() != 1 + 2 * curve.field_bytes() || peer_pub_key[0] != 0x04 {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let peer = EcdhPublicKey::from_sec1_bytes(curve, peer_pub_key)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let secret = self
            .private
            .diffie_hellman(&peer)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(secret.as_bytes()))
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

#[cfg(test)]
mod tests {
    use alloc::format;

    use crown::ecdsa::EcdsaPublicKey;

    use super::*;

    #[test]
    fn kx_group_debug_names_and_roundtrips() {
        assert_eq!(format!("{X25519:?}"), "X25519");
        assert_eq!(format!("{SECP256R1:?}"), "secp256r1");
        assert_eq!(format!("{SECP384R1:?}"), "secp384r1");
        assert_eq!(format!("{SECP521R1:?}"), "secp521r1");

        for (group, pub_len, secret_len) in [
            (X25519, 32, 32),
            (SECP256R1, 65, 32),
            (SECP384R1, 97, 48),
            (SECP521R1, 133, 66),
        ] {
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
        // FIPS 186-4 field primes p for P-256 and P-384.
        const P256_P: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ];
        const P384_P: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        ];

        for (group, curve_id, prime_p) in [
            (SECP256R1, CurveId::P256, &P256_P[..]),
            (SECP384R1, CurveId::P384, &P384_P[..]),
        ] {
            let n = curve_id.field_bytes();

            // Empty and infinity encodings
            assert_eq!(group.start().unwrap().complete(&[]).err(), Some(INVALID));
            assert_eq!(
                group.start().unwrap().complete(&[0x00]).err(),
                Some(INVALID)
            );

            // Deterministically test BOTH compressed SEC1 point parities (0x02 and 0x03)
            // against both `complete` and `start_and_complete`: TLS 1.3 ECDHE requires
            // uncompressed points only.
            for prefix in [0x02u8, 0x03u8] {
                let compressed = (1u8..128)
                    .find_map(|xv| {
                        let mut comp = alloc::vec![0u8; 1 + n];
                        comp[0] = prefix;
                        comp[n] = xv;
                        EcdsaPublicKey::from_sec1_bytes(curve_id, &comp)
                            .ok()
                            .map(|_| comp)
                    })
                    .expect("curve has a small-x compressed point");
                assert_eq!(
                    group.start().unwrap().complete(&compressed).err(),
                    Some(INVALID)
                );
                assert_eq!(group.start_and_complete(&compressed).err(), Some(INVALID));
            }

            let valid_pub = group.start().unwrap().pub_key().to_vec();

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
            let canon = (1u8..128)
                .find_map(|xv| {
                    let mut comp = alloc::vec![0u8; 1 + n];
                    comp[0] = 0x02;
                    comp[n] = xv;
                    EcdsaPublicKey::from_sec1_bytes(curve_id, &comp)
                        .ok()
                        .map(|pk| pk.to_sec1_bytes())
                })
                .expect("curve has a small-x point");
            assert!(group.start().unwrap().complete(&canon).is_ok());

            let mut non_canonical = canon;
            let mut carry = 0u16;
            for i in (0..n).rev() {
                let sum = u16::from(non_canonical[1 + i]) + u16::from(prime_p[i]) + carry;
                non_canonical[1 + i] = sum as u8;
                carry = sum >> 8;
            }
            assert_eq!(carry, 0);
            assert_eq!(
                group.start().unwrap().complete(&non_canonical).err(),
                Some(INVALID)
            );
        }
    }

    #[test]
    fn cross_group_peer_share_mismatch_rejected() {
        const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

        let p256_pub = SECP256R1.start().unwrap().pub_key().to_vec();
        let p384_pub = SECP384R1.start().unwrap().pub_key().to_vec();
        let x25519_pub = X25519.start().unwrap().pub_key().to_vec();

        assert_eq!(
            SECP384R1.start().unwrap().complete(&p256_pub).err(),
            Some(INVALID)
        );
        assert_eq!(
            SECP256R1.start().unwrap().complete(&p384_pub).err(),
            Some(INVALID)
        );
        assert_eq!(
            SECP256R1.start().unwrap().complete(&x25519_pub).err(),
            Some(INVALID)
        );
        assert_eq!(
            X25519.start().unwrap().complete(&p256_pub).err(),
            Some(INVALID)
        );
    }
}
