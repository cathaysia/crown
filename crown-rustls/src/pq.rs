use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crown::ml_kem::{
    decapsulate, encapsulate, keygen, MlKemPrivateKey, MlKemPublicKey, MlKemVariant,
};
use crown::rng::fill_os_random;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::{Zeroize, Zeroizing};

use crate::kx;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

const X25519_LEN: usize = 32;
const SECP256R1_LEN: usize = 65;
const SECP384R1_LEN: usize = 97;
const MLKEM768_ENCAP_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const MLKEM1024_ENCAP_LEN: usize = 1568;
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

/// Post-quantum hybrid `X25519MLKEM768` key exchange (`draft-ietf-tls-ecdhe-mlkem`).
///
/// Post-quantum component comes first:
/// - Client share: `ML-KEM-768 ek (1184 B) || X25519 pk (32 B)`
/// - Server share: `ML-KEM-768 ct (1088 B) || X25519 pk (32 B)`
/// - Shared secret: `ML-KEM-768 ss (32 B) || X25519 ss (32 B)`
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    classical: kx::X25519,
    post_quantum: MLKEM768,
    name: NamedGroup::X25519MLKEM768,
    layout: Layout {
        classical_share_len: X25519_LEN,
        post_quantum_client_share_len: MLKEM768_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM768_CIPHERTEXT_LEN,
        post_quantum_first: true,
    },
};

/// Post-quantum hybrid `SecP256r1MLKEM768` key exchange (`draft-ietf-tls-ecdhe-mlkem`).
///
/// Classical component comes first:
/// - Client share: `P-256 pk (65 B) || ML-KEM-768 ek (1184 B)`
/// - Server share: `P-256 pk (65 B) || ML-KEM-768 ct (1088 B)`
/// - Shared secret: `P-256 ss (32 B) || ML-KEM-768 ss (32 B)`
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    classical: kx::SECP256R1,
    post_quantum: MLKEM768,
    name: NamedGroup::secp256r1MLKEM768,
    layout: Layout {
        classical_share_len: SECP256R1_LEN,
        post_quantum_client_share_len: MLKEM768_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM768_CIPHERTEXT_LEN,
        post_quantum_first: false,
    },
};

/// Post-quantum hybrid `SecP384r1MLKEM1024` key exchange (`draft-ietf-tls-ecdhe-mlkem`).
///
/// Classical component comes first:
/// - Client share: `P-384 pk (97 B) || ML-KEM-1024 ek (1568 B)`
/// - Server share: `P-384 pk (97 B) || ML-KEM-1024 ct (1568 B)`
/// - Shared secret: `P-384 ss (48 B) || ML-KEM-1024 ss (32 B)`
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &Hybrid {
    classical: kx::SECP384R1,
    post_quantum: MLKEM1024,
    name: NamedGroup::secp384r1MLKEM1024,
    layout: Layout {
        classical_share_len: SECP384R1_LEN,
        post_quantum_client_share_len: MLKEM1024_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM1024_CIPHERTEXT_LEN,
        post_quantum_first: false,
    },
};

/// Standalone ML-KEM-768 key exchange (`draft-ietf-tls-mlkem`).
pub static MLKEM768: &dyn SupportedKxGroup = &MlKemGroup {
    variant: MlKemVariant::MlKem768,
    group: NamedGroup::MLKEM768,
};

/// Standalone ML-KEM-1024 key exchange (`draft-ietf-tls-mlkem`).
pub static MLKEM1024: &dyn SupportedKxGroup = &MlKemGroup {
    variant: MlKemVariant::MlKem1024,
    group: NamedGroup::MLKEM1024,
};

struct MlKemGroup {
    variant: MlKemVariant,
    group: NamedGroup,
}

impl fmt::Debug for MlKemGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.group.fmt(f)
    }
}

impl SupportedKxGroup for MlKemGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new([0u8; 64]);
        fill_os_random(&mut *seed).map_err(|_| GetRandomFailed)?;
        let (pk, sk) = keygen(self.variant, &seed)
            .map_err(|_| Error::General("ML-KEM key generation failed".into()))?;

        Ok(Box::new(ActiveMlKem {
            decaps_key: Box::new(sk),
            encaps_key_bytes: pk.to_bytes().to_vec(),
            group: self.group,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let pk = MlKemPublicKey::from_bytes(self.variant, client_share)
            .map_err(|_| INVALID_KEY_SHARE)?;
        let mut msg = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *msg).map_err(|_| GetRandomFailed)?;

        let (ct, mut ss) = encapsulate(&pk, &msg).map_err(|_| INVALID_KEY_SHARE)?;
        let secret = SharedSecret::from(ss.as_slice());
        ss.zeroize();

        Ok(CompletedKeyExchange {
            group: self.group,
            pub_key: ct,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.group
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveMlKem {
    decaps_key: Box<MlKemPrivateKey>,
    encaps_key_bytes: Vec<u8>,
    group: NamedGroup,
}

impl ActiveKeyExchange for ActiveMlKem {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let mut ss = decapsulate(&self.decaps_key, peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;
        let secret = SharedSecret::from(ss.as_slice());
        ss.zeroize();
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.encaps_key_bytes
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

struct Hybrid {
    classical: &'static dyn SupportedKxGroup,
    post_quantum: &'static dyn SupportedKxGroup,
    name: NamedGroup,
    layout: Layout,
}

impl fmt::Debug for Hybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = self.classical.start()?;
        let post_quantum = self.post_quantum.start()?;
        let combined_pub_key = self
            .layout
            .concat(post_quantum.pub_key(), classical.pub_key());

        Ok(Box::new(ActiveHybrid {
            classical,
            post_quantum,
            name: self.name,
            layout: self.layout,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split_received_client_share(client_share)
            .ok_or(INVALID_KEY_SHARE)?;

        let cl = self.classical.start_and_complete(classical_share)?;
        let pq = self.post_quantum.start_and_complete(post_quantum_share)?;

        let combined_pub_key = self.layout.concat(&pq.pub_key, &cl.pub_key);
        let secret = self
            .layout
            .concat(pq.secret.secret_bytes(), cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: combined_pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybrid {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    name: NamedGroup,
    layout: Layout,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split_received_server_share(peer_pub_key)
            .ok_or(INVALID_KEY_SHARE)?;

        let cl = self.classical.complete(classical_share)?;
        let pq = self.post_quantum.complete(post_quantum_share)?;

        let secret = self.layout.concat(pq.secret_bytes(), cl.secret_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

#[derive(Clone, Copy, Debug)]
struct Layout {
    classical_share_len: usize,
    post_quantum_client_share_len: usize,
    post_quantum_server_share_len: usize,
    post_quantum_first: bool,
}

impl Layout {
    fn split_received_client_share<'a>(&self, share: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        self.split(share, self.post_quantum_client_share_len)
    }

    fn split_received_server_share<'a>(&self, share: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        self.split(share, self.post_quantum_server_share_len)
    }

    fn split<'a>(
        &self,
        share: &'a [u8],
        post_quantum_share_len: usize,
    ) -> Option<(&'a [u8], &'a [u8])> {
        if share.len() != self.classical_share_len + post_quantum_share_len {
            return None;
        }

        Some(if self.post_quantum_first {
            let (pq, classical) = share.split_at(post_quantum_share_len);
            (pq, classical)
        } else {
            let (classical, pq) = share.split_at(self.classical_share_len);
            (pq, classical)
        })
    }

    fn concat(&self, post_quantum: &[u8], classical: &[u8]) -> Vec<u8> {
        if self.post_quantum_first {
            [post_quantum, classical].concat()
        } else {
            [classical, post_quantum].concat()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_matches_ietf_wire_and_secret_order_and_fallback() {
        struct Case {
            hybrid: &'static dyn SupportedKxGroup,
            classical: &'static dyn SupportedKxGroup,
            pq: &'static dyn SupportedKxGroup,
            pq_first: bool,
            pq_client_len: usize,
            pq_server_len: usize,
            cl_len: usize,
            secret_len: usize,
        }

        let cases = [
            Case {
                hybrid: X25519MLKEM768,
                classical: kx::X25519,
                pq: MLKEM768,
                pq_first: true,
                pq_client_len: 1184,
                pq_server_len: 1088,
                cl_len: 32,
                secret_len: 64,
            },
            Case {
                hybrid: SECP256R1MLKEM768,
                classical: kx::SECP256R1,
                pq: MLKEM768,
                pq_first: false,
                pq_client_len: 1184,
                pq_server_len: 1088,
                cl_len: 65,
                secret_len: 64,
            },
            Case {
                hybrid: SECP384R1MLKEM1024,
                classical: kx::SECP384R1,
                pq: MLKEM1024,
                pq_first: false,
                pq_client_len: 1568,
                pq_server_len: 1568,
                cl_len: 97,
                secret_len: 80,
            },
        ];

        for c in cases {
            assert!(c.hybrid.usable_for_version(ProtocolVersion::TLSv1_3));
            assert!(!c.hybrid.usable_for_version(ProtocolVersion::TLSv1_2));

            // Independently assemble client share in IETF draft order to verify
            // wire layout and shared-secret concatenation without self-reference.
            let pq_client = c.pq.start().unwrap();
            let cl_client = c.classical.start().unwrap();
            let spec_client_share = if c.pq_first {
                [pq_client.pub_key(), cl_client.pub_key()].concat()
            } else {
                [cl_client.pub_key(), pq_client.pub_key()].concat()
            };

            let server = c.hybrid.start_and_complete(&spec_client_share).unwrap();
            assert_eq!(server.pub_key.len(), c.pq_server_len + c.cl_len);
            assert_eq!(server.secret.secret_bytes().len(), c.secret_len);

            let (pq_ct, cl_pk) = if c.pq_first {
                server.pub_key.split_at(c.pq_server_len)
            } else {
                let (cl, pq) = server.pub_key.split_at(c.cl_len);
                (pq, cl)
            };
            let pq_ss = pq_client.complete(pq_ct).unwrap();
            let cl_ss = cl_client.complete(cl_pk).unwrap();
            let expected_secret = if c.pq_first {
                [pq_ss.secret_bytes(), cl_ss.secret_bytes()].concat()
            } else {
                [cl_ss.secret_bytes(), pq_ss.secret_bytes()].concat()
            };
            assert_eq!(server.secret.secret_bytes(), expected_secret.as_slice());

            // Also test client-side Hybrid::complete + classical fallback placement.
            let hybrid_client = c.hybrid.start().unwrap();
            assert_eq!(hybrid_client.pub_key().len(), c.pq_client_len + c.cl_len);
            let (comp_group, comp_share) = hybrid_client.hybrid_component().unwrap();
            assert_eq!(comp_group, c.classical.name());
            let expected_slice = if c.pq_first {
                &hybrid_client.pub_key()[c.pq_client_len..]
            } else {
                &hybrid_client.pub_key()[..c.cl_len]
            };
            assert_eq!(comp_share, expected_slice);

            let cl_server = c.classical.start_and_complete(comp_share).unwrap();
            let fb_secret = hybrid_client
                .complete_hybrid_component(&cl_server.pub_key)
                .unwrap();
            assert_eq!(fb_secret.secret_bytes(), cl_server.secret.secret_bytes());

            let hybrid_client2 = c.hybrid.start().unwrap();
            let hybrid_server2 = c
                .hybrid
                .start_and_complete(hybrid_client2.pub_key())
                .unwrap();
            let client_ss2 = hybrid_client2.complete(&hybrid_server2.pub_key).unwrap();
            assert_eq!(
                client_ss2.secret_bytes(),
                hybrid_server2.secret.secret_bytes()
            );
        }
    }

    #[test]
    fn standalone_mlkem_and_hybrid_reject_invalid_shares() {
        for (group, ek_len, ct_len) in [(MLKEM768, 1184, 1088), (MLKEM1024, 1568, 1568)] {
            assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
            assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));

            let client = group.start().unwrap();
            assert_eq!(client.pub_key().len(), ek_len);
            let server = group.start_and_complete(client.pub_key()).unwrap();
            assert_eq!(server.pub_key.len(), ct_len);
            assert_eq!(
                client.complete(&server.pub_key).unwrap().secret_bytes(),
                server.secret.secret_bytes()
            );

            // Tampered ciphertext triggers FIPS 203 implicit rejection (distinct secret).
            let client2 = group.start().unwrap();
            let server2 = group.start_and_complete(client2.pub_key()).unwrap();
            let mut tampered_ct = server2.pub_key.clone();
            tampered_ct[0] ^= 0xff;
            assert_ne!(
                client2.complete(&tampered_ct).unwrap().secret_bytes(),
                server2.secret.secret_bytes()
            );

            // Invalid share lengths -> InvalidKeyShare
            assert_eq!(group.start_and_complete(&[]).err(), Some(INVALID_KEY_SHARE));
            assert_eq!(
                group
                    .start()
                    .unwrap()
                    .complete(&alloc::vec![0u8; ct_len - 1])
                    .err(),
                Some(INVALID_KEY_SHARE)
            );
        }

        // Hybrid rejects wrong lengths and invalid classical component (all-zero X25519).
        let client = X25519MLKEM768.start().unwrap();
        let mut bad_classical = client.pub_key().to_vec();
        bad_classical[1184..].fill(0);
        assert_eq!(
            X25519MLKEM768.start_and_complete(&bad_classical).err(),
            Some(INVALID_KEY_SHARE)
        );
        assert_eq!(
            X25519MLKEM768
                .start_and_complete(&bad_classical[..100])
                .err(),
            Some(INVALID_KEY_SHARE)
        );
        assert_eq!(client.complete(&[0u8; 10]).err(), Some(INVALID_KEY_SHARE));
    }
}
