//! # High-Level Cryptographic Interface
//!
//! This module provides unified, type-erased runtime-dispatch interfaces for
//! modern, safe-by-default cryptographic operations:
//!
//! - [`EvpHash`] — Modern cryptographic hashes and HMAC variants (`SHA-2`, `SHA-3`, `BLAKE2`, `SM3`)
//! - [`EvpXof`] / [`EvpXofReader`] — Type-erased extendable-output functions (`SHAKE`, `cSHAKE`, `KMAC-XOF`)
//! - [`EvpMac`] — Multi-use keyed MACs (`KMAC128`, `KMAC256`, `AES-CMAC`)
//! - [`EvpAeadCipher`] — Modern authenticated encryption (`AES-GCM`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305`, `AES-GCM-SIV`, `AES-SIV`, `Ascon-AEAD128`, etc.)
//! - [`HashFactory`] / [`HmacFactory`] — Function-pointer factories for runtime hash/HMAC selection
//!
//! For unauthenticated dynamic ciphers (`EvpBlockCipher`, `EvpStreamCipher`,
//! `EvpXts`, Key Wrap, FF1) and specialized/interoperability constructors
//! (`SHA-1`, `GMAC`, `SipHash`, `CCM`, `EAX`, `OCB3`), see
//! [`crate::hazmat::envelope`]. For legacy/broken algorithm constructors, see
//! `crown::legacy::envelope` *(feature `legacy`)*.

use crate::error::CryptoResult;

/// Factory creating a fresh type-erased hash, used by algorithms that take a
/// digest as a runtime parameter (such as RSA, X.509, and protocol KDFs).
///
/// The `EvpHash::new_*` constructors have this shape, e.g. `EvpHash::new_sha256`.
pub type HashFactory = fn() -> CryptoResult<EvpHash>;

/// Factory creating a fresh type-erased HMAC keyed with the given key.
///
/// The `EvpHash::new_*_hmac` constructors have this shape, e.g.
/// `EvpHash::new_sha256_hmac`.
pub type HmacFactory = fn(&[u8]) -> CryptoResult<EvpHash>;

mod evp_hash;
pub use evp_hash::*;

mod evp_xof;
pub use evp_xof::*;

mod evp_aead;
pub use evp_aead::*;

pub(crate) mod evp_stream;

pub(crate) mod evp_block;

pub(crate) mod evp_xts;

pub(crate) mod evp_misc;

mod evp_mac;
pub use evp_mac::*;

#[cfg(test)]
mod send_sync_tests {
    use super::*;
    use crate::hazmat::envelope::{EvpBlockCipher, EvpStreamCipher, EvpXts};

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn envelope_types_are_send_and_sync() {
        assert_send_sync::<EvpAeadCipher>();
        assert_send_sync::<EvpHash>();
        assert_send_sync::<EvpXof>();
        assert_send_sync::<EvpXofReader>();
        assert_send_sync::<EvpMac>();
        assert_send_sync::<EvpStreamCipher>();
        assert_send_sync::<EvpBlockCipher>();
        assert_send_sync::<EvpXts>();
        assert_send_sync::<crate::aead::siv::AesSiv>();
    }

    #[cfg(feature = "std")]
    #[test]
    fn concurrent_envelope_usage_across_threads() {
        use crate::core::Update;
        use crate::error::CryptoError;
        use std::sync::{Arc, Barrier};
        use std::thread;

        const AEAD_THREADS: usize = if cfg!(miri) { 2 } else { 6 };
        const AEAD_ITERS: u8 = if cfg!(miri) { 2 } else { 16 };

        let aeads: [(&str, Arc<EvpAeadCipher>); 3] = [
            (
                "aes-gcm",
                Arc::new(EvpAeadCipher::new_aes_gcm(&[0x11u8; 16]).unwrap()),
            ),
            (
                "chacha20-poly1305",
                Arc::new(EvpAeadCipher::new_chacha20_poly1305(&[0x22u8; 32]).unwrap()),
            ),
            (
                "aes-siv",
                Arc::new(EvpAeadCipher::new_aes_siv(&[0x33u8; 32]).unwrap()),
            ),
        ];

        let make_case = |tid: u8, iter: u8| {
            let mut nonce = [0u8; 12];
            nonce[0] = tid;
            nonce[1] = iter;
            let aad = [tid, iter, 0xA5, 0x5A];
            let len = if cfg!(miri) {
                const MIRI_LENS: [usize; 4] = [0, 16, 37, 65];
                MIRI_LENS[(tid as usize) * (AEAD_ITERS as usize) + (iter as usize)]
            } else {
                ((tid as usize) * 7 + (iter as usize) * 5) % 67
            };
            let plaintext: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_add(tid).wrapping_mul(iter | 1))
                .collect();
            (nonce, aad, plaintext)
        };

        for (name, cipher) in aeads {
            // Precompute single-threaded reference (ct, tag) outputs so concurrent
            // workers are verified against exact values, not just self-consistent round-trips.
            let expected: Vec<Vec<(Vec<u8>, Vec<u8>)>> = (0..AEAD_THREADS as u8)
                .map(|tid| {
                    (0..AEAD_ITERS)
                        .map(|iter| {
                            let (nonce, aad, mut ct) = make_case(tid, iter);
                            let tag = cipher
                                .seal_in_place_separate_tag(&mut ct, &nonce, &aad)
                                .unwrap();
                            (ct, tag)
                        })
                        .collect()
                })
                .collect();

            let barrier = Arc::new(Barrier::new(AEAD_THREADS));
            let mut handles = Vec::with_capacity(AEAD_THREADS);
            for (tid, ref_outputs) in expected.into_iter().enumerate() {
                let tid = tid as u8;
                let cipher = Arc::clone(&cipher);
                let barrier = Arc::clone(&barrier);
                handles.push(thread::spawn(move || {
                    barrier.wait();
                    for (iter, (exp_ct, exp_tag)) in ref_outputs.into_iter().enumerate() {
                        let iter = iter as u8;
                        let (nonce, aad, plaintext) = make_case(tid, iter);

                        let mut buf = plaintext.clone();
                        let tag = cipher
                            .seal_in_place_separate_tag(&mut buf, &nonce, &aad)
                            .unwrap();
                        assert_eq!(buf, exp_ct, "{name} ct tid={tid} iter={iter}");
                        assert_eq!(tag, exp_tag, "{name} tag tid={tid} iter={iter}");

                        let mut bad_tag = tag.clone();
                        bad_tag[0] ^= 0x01;
                        let mut tampered = buf.clone();
                        assert_eq!(
                            cipher.open_in_place_separate_tag(
                                &mut tampered,
                                &bad_tag,
                                &nonce,
                                &aad
                            ),
                            Err(CryptoError::AuthenticationFailed),
                            "{name} tampered tag tid={tid} iter={iter}"
                        );

                        cipher
                            .open_in_place_separate_tag(&mut buf, &tag, &nonce, &aad)
                            .unwrap();
                        assert_eq!(buf, plaintext, "{name} pt tid={tid} iter={iter}");
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        }

        // Feed a partial prefix on the main thread, then move EvpHash, EvpMac,
        // EvpStreamCipher, and EvpBlockCipher into spawned threads to finish and
        // verify against single-threaded reference outputs.
        let (prefix, suffix) = b"cross-thread envelope verification payload".split_at(13);
        let full = [prefix, suffix].concat();

        let mut ref_hash = EvpHash::new_sha256().unwrap();
        ref_hash.update(&full);
        let expected_hash = ref_hash.sum();
        let mut hash = EvpHash::new_sha256().unwrap();
        hash.update(prefix);
        let hash_out = thread::spawn(move || {
            hash.update(suffix);
            hash.sum()
        })
        .join()
        .unwrap();
        assert_eq!(hash_out, expected_hash);

        use crate::core::{ExtendableOutput, XofReader};

        let mut ref_xof = EvpXof::new_shake256();
        ref_xof.update(&full);
        let expected_xof: [u8; 200] = ref_xof.finalize_xof().squeeze_array();

        let mut xof = EvpXof::new_shake256();
        xof.update(prefix);
        let (xof_head, mut reader) = thread::spawn(move || {
            xof.update(suffix);
            let mut reader = xof.finalize_xof();
            let mut head = [0u8; 75];
            reader.squeeze(&mut head);
            (head, reader)
        })
        .join()
        .unwrap();
        let xof_tail = thread::spawn(move || {
            let mut tail = [0u8; 125];
            reader.squeeze(&mut tail);
            tail
        })
        .join()
        .unwrap();
        assert_eq!(
            [xof_head.as_slice(), xof_tail.as_slice()].concat(),
            expected_xof
        );

        let mut ref_mac = EvpMac::new_cmac_aes(&[0x44u8; 16]).unwrap();
        ref_mac.update(&full);
        let expected_mac = ref_mac.finalize();
        let mut mac = EvpMac::new_cmac_aes(&[0x44u8; 16]).unwrap();
        mac.update(prefix);
        let mac_out = thread::spawn(move || {
            mac.update(suffix);
            mac.finalize()
        })
        .join()
        .unwrap();
        assert_eq!(mac_out, expected_mac);

        let key16 = [0x55u8; 16];
        let iv16 = [0x66u8; 16];
        let mut ref_stream = EvpStreamCipher::new_aes_ctr(&key16, &iv16).unwrap();
        let mut expected_stream = full.clone();
        ref_stream.encrypt(&mut expected_stream).unwrap();
        let mut stream = EvpStreamCipher::new_aes_ctr(&key16, &iv16).unwrap();
        let mut stream_prefix = prefix.to_vec();
        stream.encrypt(&mut stream_prefix).unwrap();
        let stream_suffix = thread::spawn(move || {
            let mut buf = suffix.to_vec();
            stream.encrypt(&mut buf).unwrap();
            buf
        })
        .join()
        .unwrap();
        assert_eq!([stream_prefix, stream_suffix].concat(), expected_stream);

        let mut ref_block = EvpBlockCipher::new_aes_cbc(&key16, &iv16).unwrap();
        let mut expected_block = full.clone();
        ref_block.encrypt_alloc(&mut expected_block).unwrap();
        let mut block = EvpBlockCipher::new_aes_cbc(&key16, &iv16).unwrap();
        let full_for_block = full.clone();
        let (block_ct, block_pt) = thread::spawn(move || {
            let mut buf = full_for_block;
            block.encrypt_alloc(&mut buf).unwrap();
            let ct = buf.clone();
            block.decrypt_alloc(&mut buf).unwrap();
            (ct, buf)
        })
        .join()
        .unwrap();
        assert_eq!(block_ct, expected_block);
        assert_eq!(block_pt, full);

        const XTS_THREADS: usize = if cfg!(miri) { 2 } else { 4 };
        const XTS_ITERS: u8 = if cfg!(miri) { 2 } else { 16 };
        let xts_key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_add(0x70));
        let xts = Arc::new(EvpXts::new_aes_xts(&xts_key).unwrap());
        let expected_xts: Vec<Vec<Vec<u8>>> = (0..XTS_THREADS as u8)
            .map(|tid| {
                (0..XTS_ITERS)
                    .map(|iter| {
                        let mut tweak = [0u8; 16];
                        tweak[0] = tid;
                        tweak[1] = iter;
                        let mut ct: Vec<u8> =
                            (0u8..32).map(|i| i.wrapping_add(iter) ^ tid).collect();
                        xts.encrypt(&tweak, &mut ct).unwrap();
                        ct
                    })
                    .collect()
            })
            .collect();

        let xts_barrier = Arc::new(Barrier::new(XTS_THREADS));
        let mut xts_handles = Vec::with_capacity(XTS_THREADS);
        for (tid, ref_cts) in expected_xts.into_iter().enumerate() {
            let tid = tid as u8;
            let xts = Arc::clone(&xts);
            let barrier = Arc::clone(&xts_barrier);
            xts_handles.push(thread::spawn(move || {
                barrier.wait();
                for (iter, exp_ct) in ref_cts.into_iter().enumerate() {
                    let iter = iter as u8;
                    let mut tweak = [0u8; 16];
                    tweak[0] = tid;
                    tweak[1] = iter;
                    let plaintext: Vec<u8> =
                        (0u8..32).map(|i| i.wrapping_add(iter) ^ tid).collect();
                    let mut buf = plaintext.clone();
                    xts.encrypt(&tweak, &mut buf).unwrap();
                    assert_eq!(buf, exp_ct, "xts ct tid={tid} iter={iter}");
                    xts.decrypt(&tweak, &mut buf).unwrap();
                    assert_eq!(buf, plaintext, "xts pt tid={tid} iter={iter}");
                }
            }));
        }
        for h in xts_handles {
            h.join().unwrap();
        }
    }
}
