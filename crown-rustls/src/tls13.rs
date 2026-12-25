use alloc::boxed::Box;

use crown::aead::chacha20poly1305::ChaCha20Poly1305;
use crown::aead::gcm::Gcm;
use crown::aead::Aead;
use crown::block::aes::Aes;
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};
use zeroize::{Zeroize, Zeroizing};

const TAG_LEN: usize = 16;

/// The TLS 1.3 cipher suite `TLS_AES_256_GCM_SHA384`.
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_AES_256_GCM_SHA384_INTERNAL);

pub(crate) static TLS13_AES_256_GCM_SHA384_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &crate::hash::SHA384,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &HkdfUsingHmac(&crate::hmac::HMAC_SHA384),
    aead_alg: &Aes256GcmAead,
    quic: Some(&crate::quic::AES_256_GCM),
};

/// The TLS 1.3 cipher suite `TLS_AES_128_GCM_SHA256`.
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_AES_128_GCM_SHA256_INTERNAL);

pub(crate) static TLS13_AES_128_GCM_SHA256_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &crate::hash::SHA256,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &HkdfUsingHmac(&crate::hmac::HMAC_SHA256),
    aead_alg: &Aes128GcmAead,
    quic: Some(&crate::quic::AES_128_GCM),
};

/// The TLS 1.3 cipher suite `TLS_CHACHA20_POLY1305_SHA256`.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL);

pub(crate) static TLS13_CHACHA20_POLY1305_SHA256_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &crate::hash::SHA256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&crate::hmac::HMAC_SHA256),
    aead_alg: &ChaCha20Poly1305Aead,
    quic: Some(&crate::quic::CHACHA20_POLY1305),
};

fn iv_to_zeroizing(iv: Iv) -> Zeroizing<[u8; NONCE_LEN]> {
    let mut bytes = [0u8; NONCE_LEN];
    bytes.copy_from_slice(iv.as_ref());
    Zeroizing::new(bytes)
}

struct Aes128GcmAead;

impl Tls13AeadAlgorithm for Aes128GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let aead = Aes::new(key.as_ref())
            .expect("rustls supplies 16-byte AES-128 key")
            .to_gcm()
            .expect("AES-GCM initialization cannot fail");
        Box::new(Tls13MessageEncrypter {
            aead,
            iv: iv_to_zeroizing(iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let aead = Aes::new(key.as_ref())
            .expect("rustls supplies 16-byte AES-128 key")
            .to_gcm()
            .expect("AES-GCM initialization cannot fail");
        Box::new(Tls13MessageDecrypter {
            aead,
            iv: iv_to_zeroizing(iv),
        })
    }

    fn key_len(&self) -> usize {
        16
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }
}

struct Aes256GcmAead;

impl Tls13AeadAlgorithm for Aes256GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let aead = Aes::new(key.as_ref())
            .expect("rustls supplies 32-byte AES-256 key")
            .to_gcm()
            .expect("AES-GCM initialization cannot fail");
        Box::new(Tls13MessageEncrypter {
            aead,
            iv: iv_to_zeroizing(iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let aead = Aes::new(key.as_ref())
            .expect("rustls supplies 32-byte AES-256 key")
            .to_gcm()
            .expect("AES-GCM initialization cannot fail");
        Box::new(Tls13MessageDecrypter {
            aead,
            iv: iv_to_zeroizing(iv),
        })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }
}

struct ChaCha20Poly1305Aead;

impl Tls13AeadAlgorithm for ChaCha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        let aead = ChaCha20Poly1305::new(key.as_ref())
            .expect("rustls supplies 32-byte ChaCha20-Poly1305 key");
        Box::new(Tls13MessageEncrypter {
            aead,
            iv: iv_to_zeroizing(iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        let aead = ChaCha20Poly1305::new(key.as_ref())
            .expect("rustls supplies 32-byte ChaCha20-Poly1305 key");
        Box::new(Tls13MessageDecrypter {
            aead,
            iv: iv_to_zeroizing(iv),
        })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

struct Tls13MessageEncrypter<A> {
    aead: A,
    iv: Zeroizing<[u8; NONCE_LEN]>,
}

struct Tls13MessageDecrypter<A> {
    aead: A,
    iv: Zeroizing<[u8; NONCE_LEN]>,
}

impl<A: Aead<TAG_LEN> + Send + Sync> MessageEncrypter for Tls13MessageEncrypter<A> {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let mut nonce = Nonce::new(&Iv::from(*self.iv), seq);
        let aad = make_tls13_aad(total_len);
        let tag_res = self
            .aead
            .seal_in_place_separate_tag(payload.as_mut(), &nonce.0, &aad)
            .map_err(|_| Error::EncryptError);
        nonce.0.zeroize();
        let tag = tag_res?;
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // RFC 8446 Section 5.1: legacy_record_version is TLS 1.2 (0x0303).
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl<A: Aead<TAG_LEN> + Send + Sync> MessageDecrypter for Tls13MessageDecrypter<A> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }

        let mut nonce = Nonce::new(&Iv::from(*self.iv), seq);
        let aad = make_tls13_aad(payload.len());
        let plain_len_res = self
            .aead
            .open_in_place(payload, &nonce.0, &aad)
            .map(|plain| plain.len())
            .map_err(|_| Error::DecryptError);
        nonce.0.zeroize();
        let plain_len = plain_len_res?;

        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::cipher::OutboundChunks;

    use super::*;

    fn verify_enc_dec(mut enc: Box<dyn MessageEncrypter>, mut dec: Box<dyn MessageDecrypter>) {
        let payload = b"tls13 record payload";
        let plain = OutboundPlainMessage {
            typ: ContentType::Handshake,
            version: ProtocolVersion::TLSv1_3,
            payload: OutboundChunks::Single(payload),
        };
        let ct = enc.encrypt(plain, 7).unwrap();
        // RFC 8446 §5.1: outer record must mask inner ContentType and force legacy TLS 1.2 version.
        assert_eq!(ct.typ, ContentType::ApplicationData);
        assert_eq!(ct.version, ProtocolVersion::TLSv1_2);
        assert_eq!(
            ct.payload.as_ref().len(),
            enc.encrypted_payload_len(payload.len())
        );

        // Wrong sequence number -> DecryptError
        let mut bad_seq = ct.payload.as_ref().to_vec();
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(ct.typ, ct.version, &mut bad_seq),
                8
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
                7
            )
            .unwrap_err(),
            Error::DecryptError
        );

        // Tampered ciphertext -> DecryptError
        let mut bad_ct = ct.payload.as_ref().to_vec();
        bad_ct[0] ^= 0x80;
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(ct.typ, ct.version, &mut bad_ct),
                7
            )
            .unwrap_err(),
            Error::DecryptError
        );

        // Truncated payload (< TAG_LEN) -> DecryptError
        let mut short = alloc::vec![0u8; TAG_LEN - 1];
        assert_eq!(
            dec.decrypt(InboundOpaqueMessage::new(ct.typ, ct.version, &mut short), 7)
                .unwrap_err(),
            Error::DecryptError
        );

        // Valid decrypt recovers plaintext and original inner content type (Handshake != outer ApplicationData).
        let mut good = ct.payload.as_ref().to_vec();
        let out = dec
            .decrypt(InboundOpaqueMessage::new(ct.typ, ct.version, &mut good), 7)
            .unwrap();
        assert_eq!(out.typ, ContentType::Handshake);
        assert_eq!(out.payload, payload);

        // Empty plaintext boundary also round-trips cleanly.
        let empty_ct = enc
            .encrypt(
                OutboundPlainMessage {
                    typ: ContentType::Alert,
                    version: ProtocolVersion::TLSv1_3,
                    payload: OutboundChunks::Single(b""),
                },
                8,
            )
            .unwrap();
        assert_eq!(
            empty_ct.payload.as_ref().len(),
            enc.encrypted_payload_len(0)
        );
        let mut empty_buf = empty_ct.payload.as_ref().to_vec();
        let empty_out = dec
            .decrypt(
                InboundOpaqueMessage::new(empty_ct.typ, empty_ct.version, &mut empty_buf),
                8,
            )
            .unwrap();
        assert_eq!(empty_out.typ, ContentType::Alert);
        assert!(empty_out.payload.is_empty());
    }

    #[test]
    fn tls13_aead_roundtrip_extract_keys_and_tamper_rejection() {
        let iv_bytes = [0x22u8; NONCE_LEN];
        let key32 = [0x11u8; 32];

        assert_eq!(Aes128GcmAead.key_len(), 16);
        assert_eq!(Aes256GcmAead.key_len(), 32);
        assert_eq!(ChaCha20Poly1305Aead.key_len(), 32);

        match Aes256GcmAead.extract_keys(AeadKey::from(key32), Iv::from(iv_bytes)) {
            Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv }) => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &iv_bytes);
            }
            _ => panic!("expected ConnectionTrafficSecrets::Aes256Gcm"),
        }
        match ChaCha20Poly1305Aead.extract_keys(AeadKey::from(key32), Iv::from(iv_bytes)) {
            Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }) => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &iv_bytes);
            }
            _ => panic!("expected ConnectionTrafficSecrets::Chacha20Poly1305"),
        }
        match Aes128GcmAead.extract_keys(AeadKey::from(key32), Iv::from(iv_bytes)) {
            Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv }) => {
                assert_eq!(key.as_ref(), &key32);
                assert_eq!(iv.as_ref(), &iv_bytes);
            }
            _ => panic!("expected ConnectionTrafficSecrets::Aes128Gcm"),
        }

        for alg in [
            &Aes256GcmAead as &dyn Tls13AeadAlgorithm,
            &ChaCha20Poly1305Aead,
        ] {
            verify_enc_dec(
                alg.encrypter(AeadKey::from(key32), Iv::from(iv_bytes)),
                alg.decrypter(AeadKey::from(key32), Iv::from(iv_bytes)),
            );
        }

        // rustls 0.23 does not expose a public 16-byte AeadKey constructor; verify AES-128 framing directly.
        let enc128 = Box::new(Tls13MessageEncrypter {
            aead: Aes::new(&[0x11u8; 16]).unwrap().to_gcm().unwrap(),
            iv: iv_to_zeroizing(Iv::from(iv_bytes)),
        });
        let dec128 = Box::new(Tls13MessageDecrypter {
            aead: Aes::new(&[0x11u8; 16]).unwrap().to_gcm().unwrap(),
            iv: iv_to_zeroizing(Iv::from(iv_bytes)),
        });
        verify_enc_dec(enc128, dec128);
    }
}
