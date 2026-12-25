use alloc::boxed::Box;

use crown::aead::chacha20poly1305::ChaCha20Poly1305;
use crown::aead::gcm::Gcm;
use crown::aead::Aead;
use crown::block::aes::Aes;
use rustls::crypto::cipher::{
    make_tls12_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape,
    MessageDecrypter, MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::KeyExchangeAlgorithm;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite,
};
use zeroize::{Zeroize, Zeroizing};

const TAG_LEN: usize = 16;
const GCM_EXPLICIT_NONCE_LEN: usize = 8;
const GCM_OVERHEAD: usize = GCM_EXPLICIT_NONCE_LEN + TAG_LEN;
const MAX_FRAGMENT_LEN: usize = 16384;

/// The TLS 1.2 cipher suite `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`.
pub static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            hash_provider: &crate::hash::SHA384,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &AES256_GCM,
        prf_provider: &PrfUsingHmac(&crate::hmac::HMAC_SHA384),
    });

/// The TLS 1.2 cipher suite `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`.
pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &crate::hash::SHA256,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &AES128_GCM,
        prf_provider: &PrfUsingHmac(&crate::hmac::HMAC_SHA256),
    });

/// The TLS 1.2 cipher suite `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`.
pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &crate::hash::SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &ChaCha20Poly1305Tls12,
        prf_provider: &PrfUsingHmac(&crate::hmac::HMAC_SHA256),
    });

/// The TLS 1.2 cipher suite `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`.
pub static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            hash_provider: &crate::hash::SHA384,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &AES256_GCM,
        prf_provider: &PrfUsingHmac(&crate::hmac::HMAC_SHA384),
    });

/// The TLS 1.2 cipher suite `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &crate::hash::SHA256,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &AES128_GCM,
        prf_provider: &PrfUsingHmac(&crate::hmac::HMAC_SHA256),
    });

/// The TLS 1.2 cipher suite `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`.
pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &crate::hash::SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &ChaCha20Poly1305Tls12,
        prf_provider: &PrfUsingHmac(&crate::hmac::HMAC_SHA256),
    });

static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

static AES128_GCM: GcmAlgorithm = GcmAlgorithm(AesGcmKeySize::Aes128);
static AES256_GCM: GcmAlgorithm = GcmAlgorithm(AesGcmKeySize::Aes256);

#[derive(Clone, Copy)]
enum AesGcmKeySize {
    Aes128,
    Aes256,
}

impl AesGcmKeySize {
    const fn len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }
}

struct GcmAlgorithm(AesGcmKeySize);

impl Tls12AeadAlgorithm for GcmAlgorithm {
    fn encrypter(
        &self,
        enc_key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        let aead = Aes::new(enc_key.as_ref())
            .expect("rustls supplies valid AES key length")
            .to_gcm()
            .expect("AES-GCM initialization cannot fail");
        let iv = gcm_iv_bytes(write_iv, explicit);
        Box::new(GcmMessageEncrypter {
            aead,
            iv: Zeroizing::new(iv),
        })
    }

    fn decrypter(&self, dec_key: AeadKey, dec_iv: &[u8]) -> Box<dyn MessageDecrypter> {
        debug_assert_eq!(dec_iv.len(), 4);
        let aead = Aes::new(dec_key.as_ref())
            .expect("rustls supplies valid AES key length")
            .to_gcm()
            .expect("AES-GCM initialization cannot fail");
        let mut salt = [0u8; 4];
        salt.copy_from_slice(dec_iv);
        Box::new(GcmMessageDecrypter {
            aead,
            dec_salt: Zeroizing::new(salt),
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.0.len(),
            fixed_iv_len: 4,
            explicit_nonce_len: GCM_EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let iv = Iv::new(gcm_iv_bytes(write_iv, explicit));
        Ok(match self.0 {
            AesGcmKeySize::Aes128 => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            AesGcmKeySize::Aes256 => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
        })
    }
}

struct ChaCha20Poly1305Tls12;

impl Tls12AeadAlgorithm for ChaCha20Poly1305Tls12 {
    fn encrypter(&self, enc_key: AeadKey, enc_iv: &[u8], _: &[u8]) -> Box<dyn MessageEncrypter> {
        debug_assert_eq!(enc_iv.len(), NONCE_LEN);
        let aead = ChaCha20Poly1305::new(enc_key.as_ref())
            .expect("rustls supplies 32-byte ChaCha20-Poly1305 key");
        let mut iv = [0u8; NONCE_LEN];
        iv.copy_from_slice(enc_iv);
        Box::new(ChaCha20Poly1305MessageEncrypter {
            aead,
            enc_offset: Zeroizing::new(iv),
        })
    }

    fn decrypter(&self, dec_key: AeadKey, dec_iv: &[u8]) -> Box<dyn MessageDecrypter> {
        debug_assert_eq!(dec_iv.len(), NONCE_LEN);
        let aead = ChaCha20Poly1305::new(dec_key.as_ref())
            .expect("rustls supplies 32-byte ChaCha20-Poly1305 key");
        let mut iv = [0u8; NONCE_LEN];
        iv.copy_from_slice(dec_iv);
        Box::new(ChaCha20Poly1305MessageDecrypter {
            aead,
            dec_offset: Zeroizing::new(iv),
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 32,
            fixed_iv_len: NONCE_LEN,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        debug_assert_eq!(iv.len(), NONCE_LEN);
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 {
            key,
            iv: Iv::copy(iv),
        })
    }
}

struct GcmMessageEncrypter<A> {
    aead: A,
    iv: Zeroizing<[u8; NONCE_LEN]>,
}

struct GcmMessageDecrypter<A> {
    aead: A,
    dec_salt: Zeroizing<[u8; 4]>,
}

impl<A: Aead<TAG_LEN> + Send + Sync> MessageEncrypter for GcmMessageEncrypter<A> {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        let mut nonce = Nonce::new(&Iv::new(*self.iv), seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        payload.extend_from_slice(&nonce.0[4..]);
        payload.extend_from_chunks(&msg.payload);

        let tag_res = self
            .aead
            .seal_in_place_separate_tag(
                &mut payload.as_mut()[GCM_EXPLICIT_NONCE_LEN..],
                &nonce.0,
                &aad,
            )
            .map_err(|_| Error::EncryptError);
        nonce.0.zeroize();
        let tag = tag_res?;
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_OVERHEAD
    }
}

impl<A: Aead<TAG_LEN> + Send + Sync> MessageDecrypter for GcmMessageDecrypter<A> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &msg.payload;
        if payload.len() < GCM_OVERHEAD {
            return Err(Error::DecryptError);
        }

        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&*self.dec_salt);
        nonce[4..].copy_from_slice(&payload[..GCM_EXPLICIT_NONCE_LEN]);

        let aad = make_tls12_aad(seq, msg.typ, msg.version, payload.len() - GCM_OVERHEAD);

        let payload = &mut msg.payload;
        let plain_len_res = self
            .aead
            .open_in_place(&mut payload[GCM_EXPLICIT_NONCE_LEN..], &nonce, &aad)
            .map(|plain| plain.len())
            .map_err(|_| Error::DecryptError);
        nonce.zeroize();
        let plain_len = plain_len_res?;

        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        payload.copy_within(
            GCM_EXPLICIT_NONCE_LEN..GCM_EXPLICIT_NONCE_LEN + plain_len,
            0,
        );
        payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}

struct ChaCha20Poly1305MessageEncrypter {
    aead: ChaCha20Poly1305,
    enc_offset: Zeroizing<[u8; NONCE_LEN]>,
}

struct ChaCha20Poly1305MessageDecrypter {
    aead: ChaCha20Poly1305,
    dec_offset: Zeroizing<[u8; NONCE_LEN]>,
}

impl MessageEncrypter for ChaCha20Poly1305MessageEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);

        let mut nonce = Nonce::new(&Iv::new(*self.enc_offset), seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        let tag_res = self
            .aead
            .seal_in_place_separate_tag(payload.as_mut(), &nonce.0, &aad)
            .map_err(|_| Error::EncryptError);
        nonce.0.zeroize();
        let tag = tag_res?;
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN
    }
}

impl MessageDecrypter for ChaCha20Poly1305MessageDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &msg.payload;
        if payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }

        let mut nonce = Nonce::new(&Iv::new(*self.dec_offset), seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, payload.len() - TAG_LEN);

        let payload = &mut msg.payload;
        let plain_len_res = self
            .aead
            .open_in_place(payload, &nonce.0, &aad)
            .map(|plain| plain.len())
            .map_err(|_| Error::DecryptError);
        nonce.0.zeroize();
        let plain_len = plain_len_res?;

        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}

fn gcm_iv_bytes(write_iv: &[u8], explicit: &[u8]) -> [u8; NONCE_LEN] {
    debug_assert_eq!(write_iv.len(), 4);
    debug_assert_eq!(explicit.len(), GCM_EXPLICIT_NONCE_LEN);

    let mut iv = [0u8; NONCE_LEN];
    iv[..4].copy_from_slice(write_iv);
    iv[4..].copy_from_slice(explicit);
    iv
}

#[cfg(test)]
mod tests {
    use rustls::crypto::cipher::OutboundChunks;
    use rustls::{ContentType, ProtocolVersion};

    use super::*;

    fn verify_tls12_enc_dec(
        mut enc: Box<dyn MessageEncrypter>,
        mut dec: Box<dyn MessageDecrypter>,
        min_overhead: usize,
    ) {
        let plain = OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: OutboundChunks::Single(b"tls12 record payload"),
        };
        let ct = enc.encrypt(plain, 9).unwrap();

        // Wrong sequence number -> DecryptError
        let mut bad_seq = ct.payload.as_ref().to_vec();
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(ct.typ, ct.version, &mut bad_seq),
                10
            )
            .unwrap_err(),
            Error::DecryptError
        );

        // Wrong AAD (content type) -> DecryptError
        let mut bad_aad = ct.payload.as_ref().to_vec();
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(ContentType::Handshake, ct.version, &mut bad_aad),
                9
            )
            .unwrap_err(),
            Error::DecryptError
        );

        // Tampered tag -> DecryptError
        let mut bad_tag = ct.payload.as_ref().to_vec();
        *bad_tag.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(ct.typ, ct.version, &mut bad_tag),
                9
            )
            .unwrap_err(),
            Error::DecryptError
        );

        // Tampered prefix (explicit nonce for GCM or ciphertext for ChaCha20) -> DecryptError
        let mut bad_prefix = ct.payload.as_ref().to_vec();
        bad_prefix[0] ^= 0x01;
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(ct.typ, ct.version, &mut bad_prefix),
                9
            )
            .unwrap_err(),
            Error::DecryptError
        );

        // Truncated payload (< overhead) -> DecryptError
        let mut short = alloc::vec![0u8; min_overhead - 1];
        assert_eq!(
            dec.decrypt(InboundOpaqueMessage::new(ct.typ, ct.version, &mut short), 9)
                .unwrap_err(),
            Error::DecryptError
        );

        // Valid decrypt recovers plaintext.
        let mut good = ct.payload.as_ref().to_vec();
        let out = dec
            .decrypt(InboundOpaqueMessage::new(ct.typ, ct.version, &mut good), 9)
            .unwrap();
        assert_eq!(out.typ, ContentType::ApplicationData);
        assert_eq!(out.payload, b"tls12 record payload");

        // Oversized plaintext (> MAX_FRAGMENT_LEN) -> PeerSentOversizedRecord.
        let big = alloc::vec![0xab; MAX_FRAGMENT_LEN + 1];
        let big_ct = enc
            .encrypt(
                OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: OutboundChunks::Single(&big),
                },
                11,
            )
            .unwrap();
        let mut big_buf = big_ct.payload.as_ref().to_vec();
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(big_ct.typ, big_ct.version, &mut big_buf),
                11
            )
            .unwrap_err(),
            Error::PeerSentOversizedRecord
        );
    }

    #[test]
    fn tls12_aead_roundtrip_extract_keys_tamper_and_oversize() {
        let key32 = [0x33u8; 32];
        let fixed_iv4 = [0x44u8; 4];
        let explicit_iv8 = [0x55u8; 8];
        let expected_gcm_iv = [
            0x44, 0x44, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        ];
        let chacha_iv12 = [0x66u8; NONCE_LEN];

        let s128 = AES128_GCM.key_block_shape();
        assert_eq!(
            (s128.enc_key_len, s128.fixed_iv_len, s128.explicit_nonce_len),
            (16, 4, 8)
        );
        let s256 = AES256_GCM.key_block_shape();
        assert_eq!(
            (s256.enc_key_len, s256.fixed_iv_len, s256.explicit_nonce_len),
            (32, 4, 8)
        );
        let scc = ChaCha20Poly1305Tls12.key_block_shape();
        assert_eq!(
            (scc.enc_key_len, scc.fixed_iv_len, scc.explicit_nonce_len),
            (32, 12, 0)
        );

        match AES256_GCM.extract_keys(AeadKey::from(key32), &fixed_iv4, &explicit_iv8) {
            Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv }) => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &expected_gcm_iv);
            }
            _ => panic!("expected ConnectionTrafficSecrets::Aes256Gcm"),
        }
        match ChaCha20Poly1305Tls12.extract_keys(AeadKey::from(key32), &chacha_iv12, &[]) {
            Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }) => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &chacha_iv12);
            }
            _ => panic!("expected ConnectionTrafficSecrets::Chacha20Poly1305"),
        }
        match AES128_GCM.extract_keys(AeadKey::from(key32), &fixed_iv4, &explicit_iv8) {
            Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv }) => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &expected_gcm_iv);
            }
            _ => panic!("expected ConnectionTrafficSecrets::Aes128Gcm"),
        }

        verify_tls12_enc_dec(
            AES256_GCM.encrypter(AeadKey::from(key32), &fixed_iv4, &explicit_iv8),
            AES256_GCM.decrypter(AeadKey::from(key32), &fixed_iv4),
            GCM_OVERHEAD,
        );
        verify_tls12_enc_dec(
            ChaCha20Poly1305Tls12.encrypter(AeadKey::from(key32), &chacha_iv12, &[]),
            ChaCha20Poly1305Tls12.decrypter(AeadKey::from(key32), &chacha_iv12),
            TAG_LEN,
        );

        // rustls 0.23 does not expose a public 16-byte AeadKey constructor; verify AES-128 framing directly.
        let enc128 = Box::new(GcmMessageEncrypter {
            aead: Aes::new(&[0x33u8; 16]).unwrap().to_gcm().unwrap(),
            iv: Zeroizing::new(gcm_iv_bytes(&fixed_iv4, &explicit_iv8)),
        });
        let dec128 = Box::new(GcmMessageDecrypter {
            aead: Aes::new(&[0x33u8; 16]).unwrap().to_gcm().unwrap(),
            dec_salt: Zeroizing::new(fixed_iv4),
        });
        verify_tls12_enc_dec(enc128, dec128, GCM_OVERHEAD);
    }
}
