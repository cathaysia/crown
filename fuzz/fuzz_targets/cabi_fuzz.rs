#![no_main]

//! Fuzz target exercising the `crown` operations exposed across the `crown-cabi`
//! C-ABI boundary (untrusted slice lengths, incremental streaming chunks,
//! boundary/zero-length buffers, key/IV/tag validation, AEAD open/seal,
//! XOF squeezing, XTS tweaks, and PKI/PQC key parsing).
//!
//! Note: `crown-cabi` declares `crate-type = ["staticlib"]` in
//! `crown-cabi/Cargo.toml`, so Cargo cannot link it directly as an `rlib`
//! dependency inside `fuzz/Cargo.toml`. This target mirrors `crown-cabi`'s
//! untrusted-input surface directly against `crown` so `fuzz/` remains cleanly
//! buildable with `cargo check --manifest-path fuzz/Cargo.toml` and `cargo fuzz`.

use arbitrary::Arbitrary;
use crown::core::{ExtendableOutput, Update, XofReader};
use crown::envelope::{EvpAeadCipher, EvpHash, EvpMac, EvpXof};
use crown::hazmat::envelope::{EvpBlockCipher, EvpStreamCipher, EvpXts};
use crown::ml_dsa::{MlDsaPrivateKey, MlDsaPublicKey, MlDsaVariant};
use crown::ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant};
use crown::x509::{PrivateKeyInfo, SubjectPublicKeyInfo};
use libfuzzer_sys::fuzz_target;

const MAX_LEN: usize = 8 * 1024;

#[derive(Arbitrary, Debug)]
enum Action {
    AeadBoundary {
        alg: u8,
        key: Vec<u8>,
        nonce: Vec<u8>,
        aad: Vec<u8>,
        data: Vec<u8>,
        tag: Vec<u8>,
    },
    BlockBoundary {
        alg: u8,
        key: Vec<u8>,
        iv: Vec<u8>,
        pt: Vec<u8>,
        ct: Vec<u8>,
    },
    StreamBoundary {
        alg: u8,
        key: Vec<u8>,
        iv: Vec<u8>,
        chunks: Vec<Vec<u8>>,
    },
    XtsBoundary {
        key: Vec<u8>,
        tweak: Vec<u8>,
        data: Vec<u8>,
    },
    HashMacXofBoundary {
        alg: u8,
        key: Vec<u8>,
        chunks: Vec<Vec<u8>>,
        squeeze_lens: Vec<u16>,
    },
    PkiAndPqcParse {
        spki: Vec<u8>,
        pkcs8: Vec<u8>,
        variant: u8,
        raw_key: Vec<u8>,
        ct_or_sig: Vec<u8>,
    },
}

fn clamp(b: &[u8]) -> &[u8] {
    &b[..b.len().min(MAX_LEN)]
}

fuzz_target!(|action: Action| {
    match action {
        Action::AeadBoundary {
            alg,
            key,
            nonce,
            aad,
            data,
            tag,
        } => {
            let key = clamp(&key);
            let nonce = clamp(&nonce);
            let aad = clamp(&aad);
            let data = clamp(&data);
            let tag = clamp(&tag);

            let cipher = match alg % 5 {
                0 => EvpAeadCipher::new_aes_gcm(key),
                1 => EvpAeadCipher::new_chacha20_poly1305(key),
                2 => EvpAeadCipher::new_xchacha20_poly1305(key),
                3 => EvpAeadCipher::new_aes_gcm_siv(key),
                _ => EvpAeadCipher::new_ascon_aead128(key),
            };
            let Ok(cipher) = cipher else {
                return;
            };

            let mut buf = data.to_vec();
            if let Ok(sealed_tag) = cipher.seal_in_place_separate_tag(&mut buf, nonce, aad) {
                cipher
                    .open_in_place_separate_tag(&mut buf, &sealed_tag, nonce, aad)
                    .expect("cabi aead open rejected freshly sealed ciphertext");
                assert_eq!(buf, data);
            }

            let mut fuzzed = data.to_vec();
            let _ = cipher.open_in_place_separate_tag(&mut fuzzed, tag, nonce, aad);
        }
        Action::BlockBoundary {
            alg,
            key,
            iv,
            pt,
            ct,
        } => {
            let key = clamp(&key);
            let iv = clamp(&iv);
            let pt = clamp(&pt);
            let ct = clamp(&ct);

            let cipher = match alg % 3 {
                0 => EvpBlockCipher::new_aes_cbc(key, iv),
                1 => EvpBlockCipher::new_sm4_cbc(key, iv),
                _ => EvpBlockCipher::new_aria_cbc(key, iv),
            };
            let Ok(mut cipher) = cipher else {
                return;
            };

            let mut buf = pt.to_vec();
            if cipher.encrypt_alloc(&mut buf).is_ok() {
                cipher
                    .decrypt_alloc(&mut buf)
                    .expect("cabi cbc decrypt failed");
                assert_eq!(buf, pt);
            }

            let mut untrusted = ct.to_vec();
            let _ = cipher.decrypt_alloc(&mut untrusted);
        }
        Action::StreamBoundary {
            alg,
            key,
            iv,
            chunks,
        } => {
            let key = clamp(&key);
            let iv = clamp(&iv);
            let make = || match alg % 3 {
                0 => EvpStreamCipher::new_aes_ctr(key, iv),
                1 => EvpStreamCipher::new_chacha20(key, iv),
                _ => EvpStreamCipher::new_sm4_ctr(key, iv),
            };
            let (Ok(mut enc), Ok(mut dec)) = (make(), make()) else {
                return;
            };
            for chunk in chunks.iter().take(16) {
                let orig = clamp(chunk);
                let mut buf = orig.to_vec();
                enc.encrypt(&mut buf).unwrap();
                dec.encrypt(&mut buf).unwrap();
                assert_eq!(buf, orig);
            }
        }
        Action::XtsBoundary { key, tweak, data } => {
            let Ok(xts) = EvpXts::new_aes_xts(clamp(&key)) else {
                return;
            };
            let mut tweak_arr = [0u8; 16];
            let take = tweak.len().min(16);
            tweak_arr[..take].copy_from_slice(&tweak[..take]);
            let orig = clamp(&data);
            let mut buf = orig.to_vec();
            if xts.encrypt(&tweak_arr, &mut buf).is_ok() {
                xts.decrypt(&tweak_arr, &mut buf).unwrap();
                assert_eq!(buf, orig);
            }
        }
        Action::HashMacXofBoundary {
            alg,
            key,
            chunks,
            squeeze_lens,
        } => {
            let hash = match alg % 4 {
                0 => EvpHash::new_sha256(),
                1 => EvpHash::new_sha512(),
                2 => EvpHash::new_sha3_256(),
                _ => EvpHash::new_sm3(),
            };
            if let Ok(mut h) = hash {
                for c in chunks.iter().take(16) {
                    h.update(clamp(c));
                }
                let _ = h.sum();
            }

            if let Ok(mut mac) = EvpHash::new_sha256_hmac(clamp(&key)) {
                for c in chunks.iter().take(16) {
                    mac.update(clamp(c));
                }
                let _ = mac.sum();
            }
            if let Ok(mut cmac) = EvpMac::new_cmac_aes(clamp(&key)) {
                for c in chunks.iter().take(16) {
                    cmac.update(clamp(c));
                }
                let _ = cmac.finalize();
            }

            let mut xof = if alg & 1 == 0 {
                EvpXof::new_shake128()
            } else {
                EvpXof::new_shake256()
            };
            for c in chunks.iter().take(16) {
                xof.update(clamp(c));
            }
            let mut reader = xof.finalize_xof();
            for &len in squeeze_lens.iter().take(8) {
                let mut out = vec![0u8; (len as usize).min(512)];
                reader.squeeze(&mut out);
            }
        }
        Action::PkiAndPqcParse {
            spki,
            pkcs8,
            variant,
            raw_key,
            ct_or_sig,
        } => {
            let _ = SubjectPublicKeyInfo::parse(clamp(&spki));
            let _ = PrivateKeyInfo::parse(clamp(&pkcs8));

            let kem_var = match variant % 3 {
                0 => MlKemVariant::MlKem512,
                1 => MlKemVariant::MlKem768,
                _ => MlKemVariant::MlKem1024,
            };
            let raw_key = clamp(&raw_key);
            let ct_or_sig = clamp(&ct_or_sig);
            let _ = MlKemPublicKey::from_bytes(kem_var, raw_key);
            if let Ok(sk) = MlKemPrivateKey::from_bytes(kem_var, raw_key) {
                let _ = sk.decapsulate(ct_or_sig);
            }

            let dsa_var = match variant % 3 {
                0 => MlDsaVariant::MlDsa44,
                1 => MlDsaVariant::MlDsa65,
                _ => MlDsaVariant::MlDsa87,
            };
            if let Ok(pk) = MlDsaPublicKey::from_bytes(dsa_var, raw_key) {
                let _ = pk.verify(b"cabi", b"", ct_or_sig);
            }
            let _ = MlDsaPrivateKey::from_bytes(dsa_var, raw_key);
        }
    }
});
