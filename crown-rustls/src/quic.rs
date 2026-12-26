use alloc::boxed::Box;

use crown::aead::chacha20poly1305::ChaCha20Poly1305;
use crown::aead::gcm::Gcm;
use crown::aead::Aead;
use crown::block::aes::Aes;
use crown::block::BlockCipher;
use rustls::crypto::cipher::{AeadKey, Iv, Nonce, NONCE_LEN};
use rustls::quic;
use rustls::Error;
use zeroize::{Zeroize, Zeroizing};

const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;

pub(crate) static AES_128_GCM: KeyBuilder = KeyBuilder {
    kind: AeadKind::Aes128Gcm,
    // RFC 9001 Section B.1.1 / B.1.2
    confidentiality_limit: 1 << 23,
    integrity_limit: 1 << 52,
};

pub(crate) static AES_256_GCM: KeyBuilder = KeyBuilder {
    kind: AeadKind::Aes256Gcm,
    // RFC 9001 Section B.1.1 / B.1.2
    confidentiality_limit: 1 << 23,
    integrity_limit: 1 << 52,
};

pub(crate) static CHACHA20_POLY1305: KeyBuilder = KeyBuilder {
    kind: AeadKind::ChaCha20Poly1305,
    // RFC 9001 Section 6.6
    confidentiality_limit: u64::MAX,
    integrity_limit: 1 << 36,
};

#[derive(Clone, Copy)]
enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadKind {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

pub(crate) struct KeyBuilder {
    kind: AeadKind,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl quic::Algorithm for KeyBuilder {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let mut iv_bytes = [0u8; NONCE_LEN];
        iv_bytes.copy_from_slice(iv.as_ref());
        let iv = Zeroizing::new(iv_bytes);

        match self.kind {
            AeadKind::Aes128Gcm | AeadKind::Aes256Gcm => {
                let aead = Aes::new(key.as_ref())
                    .expect("rustls supplies valid AES key length")
                    .to_gcm()
                    .expect("AES-GCM initialization cannot fail");
                Box::new(PacketKey {
                    aead,
                    iv,
                    confidentiality_limit: self.confidentiality_limit,
                    integrity_limit: self.integrity_limit,
                })
            }
            AeadKind::ChaCha20Poly1305 => {
                let aead = ChaCha20Poly1305::new(key.as_ref())
                    .expect("rustls supplies valid ChaCha20-Poly1305 key length");
                Box::new(PacketKey {
                    aead,
                    iv,
                    confidentiality_limit: self.confidentiality_limit,
                    integrity_limit: self.integrity_limit,
                })
            }
        }
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        match self.kind {
            AeadKind::Aes128Gcm | AeadKind::Aes256Gcm => {
                let cipher = Aes::new(key.as_ref()).expect("rustls supplies valid AES key length");
                Box::new(AesHeaderProtectionKey(cipher))
            }
            AeadKind::ChaCha20Poly1305 => {
                let mut raw = [0u8; 32];
                raw.copy_from_slice(key.as_ref());
                Box::new(ChaCha20HeaderProtectionKey(Zeroizing::new(raw)))
            }
        }
    }

    fn aead_key_len(&self) -> usize {
        self.kind.key_len()
    }
}

struct PacketKey<A> {
    aead: A,
    iv: Zeroizing<[u8; NONCE_LEN]>,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl<A: Aead<TAG_LEN> + Send + Sync> PacketKey<A> {
    fn encrypt_with_nonce(
        &self,
        mut nonce: Nonce,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let res = self
            .aead
            .seal_in_place_separate_tag(payload, &nonce.0, header)
            .map_err(|_| Error::EncryptError);
        nonce.0.zeroize();
        let tag = res?;
        Ok(quic::Tag::from(&tag[..]))
    }

    fn decrypt_with_nonce<'a>(
        &self,
        mut nonce: Nonce,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let res = self
            .aead
            .open_in_place(payload, &nonce.0, header)
            .map(|plain| &*plain)
            .map_err(|_| Error::DecryptError);
        nonce.0.zeroize();
        res
    }
}

impl<A: Aead<TAG_LEN> + Send + Sync> quic::PacketKey for PacketKey<A> {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let iv = Iv::from(*self.iv);
        self.encrypt_with_nonce(Nonce::new(&iv, packet_number), header, payload)
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let iv = Iv::from(*self.iv);
        self.encrypt_with_nonce(
            Nonce::for_path(path_id, &iv, packet_number),
            header,
            payload,
        )
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let iv = Iv::from(*self.iv);
        self.decrypt_with_nonce(Nonce::new(&iv, packet_number), header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let iv = Iv::from(*self.iv);
        self.decrypt_with_nonce(
            Nonce::for_path(path_id, &iv, packet_number),
            header,
            payload,
        )
    }

    #[inline]
    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

struct AesHeaderProtectionKey(Aes);

impl AesHeaderProtectionKey {
    fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
        if sample.len() != SAMPLE_LEN {
            return Err(Error::General("sample of invalid length".into()));
        }
        let mut block = [0u8; SAMPLE_LEN];
        block.copy_from_slice(sample);
        let res = self.0.encrypt_block(&mut block);
        let mask = [block[0], block[1], block[2], block[3], block[4]];
        block.zeroize();
        res.map_err(|_| Error::EncryptError)?;
        Ok(mask)
    }
}

impl quic::HeaderProtectionKey for AesHeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, true)
    }

    #[inline]
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

struct ChaCha20HeaderProtectionKey(Zeroizing<[u8; 32]>);

impl ChaCha20HeaderProtectionKey {
    /// RFC 9001 Section 5.4.4: ChaCha20 single block with 32-bit LE counter
    /// from `sample[0..4]` and 96-bit nonce from `sample[4..16]`.
    fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
        if sample.len() != SAMPLE_LEN {
            return Err(Error::General("sample of invalid length".into()));
        }

        let mut initial = [0u32; 16];
        initial[0] = 0x6170_7865;
        initial[1] = 0x3320_646e;
        initial[2] = 0x7962_2d32;
        initial[3] = 0x6b20_6574;
        for (i, &chunk) in self.0.as_chunks::<4>().0.iter().enumerate() {
            initial[4 + i] = u32::from_le_bytes(chunk);
        }
        for (i, &chunk) in sample.as_chunks::<4>().0.iter().enumerate() {
            initial[12 + i] = u32::from_le_bytes(chunk);
        }

        let mut state = initial;
        for _ in 0..10 {
            quarter_round(&mut state, 0, 4, 8, 12);
            quarter_round(&mut state, 1, 5, 9, 13);
            quarter_round(&mut state, 2, 6, 10, 14);
            quarter_round(&mut state, 3, 7, 11, 15);
            quarter_round(&mut state, 0, 5, 10, 15);
            quarter_round(&mut state, 1, 6, 11, 12);
            quarter_round(&mut state, 2, 7, 8, 13);
            quarter_round(&mut state, 3, 4, 9, 14);
        }

        let w0 = state[0].wrapping_add(initial[0]).to_le_bytes();
        let w1 = state[1].wrapping_add(initial[1]).to_le_bytes();
        let mask = [w0[0], w0[1], w0[2], w0[3], w1[0]];
        initial.zeroize();
        state.zeroize();
        Ok(mask)
    }
}

impl quic::HeaderProtectionKey for ChaCha20HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.new_mask(sample)?;
        apply_header_mask(mask, first, packet_number, true)
    }

    #[inline]
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn apply_header_mask(
    mask: [u8; 5],
    first: &mut u8,
    packet_number: &mut [u8],
    masked: bool,
) -> Result<(), Error> {
    // RFC 9001 Section 5.4.1 "Header Protection Application"
    let first_mask = mask[0];
    let pn_mask = &mask[1..];

    if packet_number.len() > pn_mask.len() {
        return Err(Error::General("packet number too long".into()));
    }

    const LONG_HEADER_FORM: u8 = 0x80;
    let bits = if *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
        0x0f // Long header: 4 bits masked
    } else {
        0x1f // Short header: 5 bits masked
    };

    let first_plain = if masked {
        *first ^ (first_mask & bits)
    } else {
        *first
    };
    let pn_len = (first_plain & 0x03) as usize + 1;

    *first ^= first_mask & bits;
    for (dst, &m) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
        *dst ^= m;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use rustls::quic::{Keys, Version};
    use rustls::Side;

    use crate::tls13::{
        TLS13_AES_128_GCM_SHA256_INTERNAL, TLS13_AES_256_GCM_SHA384_INTERNAL,
        TLS13_CHACHA20_POLY1305_SHA256_INTERNAL,
    };

    #[test]
    fn quic_initial_v2_vector() {
        // draft-ietf-quic-v2-10 Appendix A.3 (RFC 9369)
        let icid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let server = Keys::initial(
            Version::V2,
            TLS13_AES_128_GCM_SHA256_INTERNAL,
            TLS13_AES_128_GCM_SHA256_INTERNAL.quic.unwrap(),
            &icid,
            Side::Server,
        );
        let mut server_payload = [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03,
            0x03, 0xee, 0xfc, 0xe7, 0xf7, 0xb3, 0x7b, 0xa1, 0xd1, 0x63, 0x2e, 0x96, 0x67, 0x78,
            0x25, 0xdd, 0xf7, 0x39, 0x88, 0xcf, 0xc7, 0x98, 0x25, 0xdf, 0x56, 0x6d, 0xc5, 0x43,
            0x0b, 0x9a, 0x04, 0x5a, 0x12, 0x00, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00,
            0x24, 0x00, 0x1d, 0x00, 0x20, 0x9d, 0x3c, 0x94, 0x0d, 0x89, 0x69, 0x0b, 0x84, 0xd0,
            0x8a, 0x60, 0x99, 0x3c, 0x14, 0x4e, 0xca, 0x68, 0x4d, 0x10, 0x81, 0x28, 0x7c, 0x83,
            0x4d, 0x53, 0x11, 0xbc, 0xf3, 0x2b, 0xb9, 0xda, 0x1a, 0x00, 0x2b, 0x00, 0x02, 0x03,
            0x04,
        ];
        let mut server_header = [
            0xd1, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
            0xb5, 0x00, 0x40, 0x75, 0x00, 0x01,
        ];
        let tag = server
            .local
            .packet
            .encrypt_in_place(1, &server_header, &mut server_payload)
            .unwrap();
        let (first, rest) = server_header.split_at_mut(1);
        let rest_len = rest.len();
        server
            .local
            .header
            .encrypt_in_place(
                &server_payload[2..18],
                &mut first[0],
                &mut rest[rest_len - 2..],
            )
            .unwrap();
        let mut server_packet = server_header.to_vec();
        server_packet.extend_from_slice(&server_payload);
        server_packet.extend_from_slice(tag.as_ref());

        let expected_server_packet = [
            0xdc, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
            0xb5, 0x00, 0x40, 0x75, 0xd9, 0x2f, 0xaa, 0xf1, 0x6f, 0x05, 0xd8, 0xa4, 0x39, 0x8c,
            0x47, 0x08, 0x96, 0x98, 0xba, 0xee, 0xa2, 0x6b, 0x91, 0xeb, 0x76, 0x1d, 0x9b, 0x89,
            0x23, 0x7b, 0xbf, 0x87, 0x26, 0x30, 0x17, 0x91, 0x53, 0x58, 0x23, 0x00, 0x35, 0xf7,
            0xfd, 0x39, 0x45, 0xd8, 0x89, 0x65, 0xcf, 0x17, 0xf9, 0xaf, 0x6e, 0x16, 0x88, 0x6c,
            0x61, 0xbf, 0xc7, 0x03, 0x10, 0x6f, 0xba, 0xf3, 0xcb, 0x4c, 0xfa, 0x52, 0x38, 0x2d,
            0xd1, 0x6a, 0x39, 0x3e, 0x42, 0x75, 0x75, 0x07, 0x69, 0x80, 0x75, 0xb2, 0xc9, 0x84,
            0xc7, 0x07, 0xf0, 0xa0, 0x81, 0x2d, 0x8c, 0xd5, 0xa6, 0x88, 0x1e, 0xaf, 0x21, 0xce,
            0xda, 0x98, 0xf4, 0xbd, 0x23, 0xf6, 0xfe, 0x1a, 0x3e, 0x2c, 0x43, 0xed, 0xd9, 0xce,
            0x7c, 0xa8, 0x4b, 0xed, 0x85, 0x21, 0xe2, 0xe1, 0x40,
        ];
        assert_eq!(server_packet.as_slice(), &expected_server_packet[..]);

        // Unprotect header and decrypt payload to exercise the receive path against the KAT.
        let mut received = expected_server_packet.to_vec();
        let (hdr, body) = received.split_at_mut(20);
        let (first, rest) = hdr.split_at_mut(1);
        let rest_len = rest.len();
        server
            .local
            .header
            .decrypt_in_place(&body[2..18], &mut first[0], &mut rest[rest_len - 2..])
            .unwrap();
        let plain = server.local.packet.decrypt_in_place(1, hdr, body).unwrap();
        assert_eq!(
            hdr,
            &[
                0xd1, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
                0xb5, 0x00, 0x40, 0x75, 0x00, 0x01,
            ]
        );
        assert_eq!(
            plain,
            &[
                0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03,
                0x03, 0xee, 0xfc, 0xe7, 0xf7, 0xb3, 0x7b, 0xa1, 0xd1, 0x63, 0x2e, 0x96, 0x67, 0x78,
                0x25, 0xdd, 0xf7, 0x39, 0x88, 0xcf, 0xc7, 0x98, 0x25, 0xdf, 0x56, 0x6d, 0xc5, 0x43,
                0x0b, 0x9a, 0x04, 0x5a, 0x12, 0x00, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00,
                0x24, 0x00, 0x1d, 0x00, 0x20, 0x9d, 0x3c, 0x94, 0x0d, 0x89, 0x69, 0x0b, 0x84, 0xd0,
                0x8a, 0x60, 0x99, 0x3c, 0x14, 0x4e, 0xca, 0x68, 0x4d, 0x10, 0x81, 0x28, 0x7c, 0x83,
                0x4d, 0x53, 0x11, 0xbc, 0xf3, 0x2b, 0xb9, 0xda, 0x1a, 0x00, 0x2b, 0x00, 0x02, 0x03,
                0x04,
            ]
        );
    }

    #[test]
    fn quic_chacha20_short_header_protection_v1_and_v2() {
        use rustls::crypto::tls13::OkmBlock;

        // RFC 9001 Appendix A.5 (v1) & RFC 9369 (v2)
        const PN: u64 = 654_360_564;
        const SECRET: [u8; 32] = [
            0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42, 0x27, 0x48, 0xad,
            0x00, 0xa1, 0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3,
            0x0f, 0x21, 0x63, 0x2b,
        ];
        const PLAIN: &[u8] = &[0x42, 0x00, 0xbf, 0xf4, 0x01];
        const EXPECTED_V1: &[u8] = &[
            0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57,
            0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb,
        ];
        const EXPECTED_V2: &[u8] = &[
            0x55, 0x58, 0xb1, 0xc6, 0x0a, 0xe7, 0xb6, 0xb9, 0x32, 0xbc, 0x27, 0xd7, 0x86, 0xf4,
            0xbc, 0x2b, 0xb2, 0x0f, 0x21, 0x62, 0xba,
        ];

        let hkdf = TLS13_CHACHA20_POLY1305_SHA256_INTERNAL.hkdf_provider;
        let quic = TLS13_CHACHA20_POLY1305_SHA256_INTERNAL.quic.unwrap();
        let expander = hkdf.expander_for_okm(&OkmBlock::new(&SECRET));

        fn expand_label(
            expander: &dyn rustls::crypto::tls13::HkdfExpander,
            label: &[u8],
            out: &mut [u8],
        ) {
            let full_label_len = 6 + label.len();
            let mut info = alloc::vec![
                (out.len() >> 8) as u8,
                (out.len() & 0xff) as u8,
                full_label_len as u8,
            ];
            info.extend_from_slice(b"tls13 ");
            info.extend_from_slice(label);
            info.push(0);
            expander.expand_slice(&[&info], out).unwrap();
        }

        for (key_lbl, iv_lbl, hp_lbl, expected) in [
            (
                &b"quic key"[..],
                &b"quic iv"[..],
                &b"quic hp"[..],
                EXPECTED_V1,
            ),
            (
                &b"quicv2 key"[..],
                &b"quicv2 iv"[..],
                &b"quicv2 hp"[..],
                EXPECTED_V2,
            ),
        ] {
            let mut key_bytes = [0u8; 32];
            let mut iv_bytes = [0u8; 12];
            let mut hp_bytes = [0u8; 32];
            expand_label(expander.as_ref(), key_lbl, &mut key_bytes);
            expand_label(expander.as_ref(), iv_lbl, &mut iv_bytes);
            expand_label(expander.as_ref(), hp_lbl, &mut hp_bytes);

            let packet = quic.packet_key(key_bytes.into(), iv_bytes.into());
            let hpk = quic.header_protection_key(hp_bytes.into());

            let mut buf = PLAIN.to_vec();
            let (header, payload) = buf.split_at_mut(4);
            let tag = packet.encrypt_in_place(PN, header, payload).unwrap();
            buf.extend_from_slice(tag.as_ref());

            let (header, sample) = buf.split_at_mut(5);
            let (first, rest) = header.split_at_mut(1);
            hpk.encrypt_in_place(&sample[..hpk.sample_len()], &mut first[0], rest)
                .unwrap();
            assert_eq!(buf.as_slice(), expected);

            let (header, sample) = buf.split_at_mut(5);
            let (first, rest) = header.split_at_mut(1);
            hpk.decrypt_in_place(&sample[..hpk.sample_len()], &mut first[0], rest)
                .unwrap();
            let (header, payload_tag) = buf.split_at_mut(4);
            let plain = packet.decrypt_in_place(PN, header, payload_tag).unwrap();
            assert_eq!(plain, &PLAIN[4..]);
        }
    }

    #[test]
    fn quic_multipath_isolates_paths_and_rejects_tampering() {
        use rustls::Error;

        let icid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let payload = b"multipath packet payload";
        let header = b"hdr";

        for suite in [
            TLS13_AES_128_GCM_SHA256_INTERNAL,
            TLS13_AES_256_GCM_SHA384_INTERNAL,
            TLS13_CHACHA20_POLY1305_SHA256_INTERNAL,
        ] {
            let keys = Keys::initial(Version::V1, suite, suite.quic.unwrap(), &icid, Side::Client);
            let pkt = &keys.local.packet;
            let hpk = &keys.local.header;

            let mut ct_path0 = payload.to_vec();
            let tag0 = pkt
                .encrypt_in_place_for_path(0, 42, header, &mut ct_path0)
                .unwrap();
            ct_path0.extend_from_slice(tag0.as_ref());

            let mut ct_path1 = payload.to_vec();
            let tag1 = pkt
                .encrypt_in_place_for_path(1, 42, header, &mut ct_path1)
                .unwrap();
            ct_path1.extend_from_slice(tag1.as_ref());

            // Distinct path IDs must produce distinct nonces and ciphertexts.
            assert_ne!(ct_path0, ct_path1);

            // Cross-path decryption, non-multipath decryption, wrong PN, wrong AAD,
            // tampered tag, and truncated buffers must fail with DecryptError.
            assert_eq!(
                pkt.decrypt_in_place_for_path(2, 42, header, &mut ct_path1.clone()),
                Err(Error::DecryptError)
            );
            assert_eq!(
                pkt.decrypt_in_place(42, header, &mut ct_path1.clone()),
                Err(Error::DecryptError)
            );
            assert_eq!(
                pkt.decrypt_in_place_for_path(1, 43, header, &mut ct_path1.clone()),
                Err(Error::DecryptError)
            );
            assert_eq!(
                pkt.decrypt_in_place_for_path(1, 42, b"bad", &mut ct_path1.clone()),
                Err(Error::DecryptError)
            );
            let mut tampered = ct_path1.clone();
            *tampered.last_mut().unwrap() ^= 0x01;
            assert_eq!(
                pkt.decrypt_in_place_for_path(1, 42, header, &mut tampered),
                Err(Error::DecryptError)
            );
            assert_eq!(
                pkt.decrypt_in_place(42, header, &mut [0u8; 15]),
                Err(Error::DecryptError)
            );

            // Matching path_id decrypts cleanly.
            assert_eq!(
                pkt.decrypt_in_place_for_path(1, 42, header, &mut ct_path1)
                    .unwrap(),
                payload
            );

            // Header protection round-trip and invalid length rejection.
            let mut first = 0x41u8;
            let mut pn = [0x12u8, 0x34];
            let sample = [0x77u8; 16];
            hpk.encrypt_in_place(&sample, &mut first, &mut pn).unwrap();
            assert_ne!((first, pn), (0x41, [0x12, 0x34]));
            hpk.decrypt_in_place(&sample, &mut first, &mut pn).unwrap();
            assert_eq!((first, pn), (0x41, [0x12, 0x34]));

            assert!(hpk
                .encrypt_in_place(&sample[..15], &mut first, &mut pn)
                .is_err());
            assert!(hpk
                .decrypt_in_place(&sample[..15], &mut first, &mut pn)
                .is_err());
            assert!(hpk
                .encrypt_in_place(&sample, &mut first, &mut [0u8; 5])
                .is_err());
        }
    }
}
