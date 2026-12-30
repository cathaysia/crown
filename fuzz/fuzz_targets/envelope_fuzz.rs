#![no_main]

use arbitrary::Arbitrary;
use crown::core::Update;
use crown::envelope::{EvpAeadCipher, EvpHash};
use crown::hazmat::envelope::{
    EvpAeadHazmatExt, EvpBlockCipher, EvpHashHazmatExt, EvpStreamCipher,
};
use crown::legacy::envelope::{
    EvpAeadLegacyExt, EvpBlockLegacyExt, EvpHashLegacyExt, EvpStreamLegacyExt,
};
use libfuzzer_sys::fuzz_target;

macro_rules! define_fuzz_actions {
    (
        hashes: [$(($hash_var:ident, $hash_chunked:ident, $hash_fn:ident)),* $(,)?],
        hashes_var: [$(($hvar_var:ident, $hvar_chunked:ident, $hvar_fn:ident)),* $(,)?],
        aead_gcm: [$(($gcm_var:ident, $gcm_fn:ident)),* $(,)?],
        aead_ccm: [$(($ccm_var:ident, $ccm_fn:ident)),* $(,)?],
        aead_eax: [$(($eax_var:ident, $eax_fn:ident)),* $(,)?],
        aead_ocb3: [$(($ocb3_var:ident, $ocb3_fn:ident)),* $(,)?],
        aead_special: [$(($aspec_var:ident, $aspec_fn:ident)),* $(,)?],
        block_cbc: [$(($cbc_var:ident, $cbc_fn:ident)),* $(,)?],
        block_cbc_rounds: [$(($cbcr_var:ident, $cbcr_fn:ident)),* $(,)?],
        block_cbc_safer: [$(($safer_var:ident, $safer_fn:ident)),* $(,)?],
        block_cbc_desx: [$(($desx_var:ident, $desx_fn:ident)),* $(,)?],
        stream_cfb: [$(($cfb_var:ident, $cfb_fn:ident)),* $(,)?],
        stream_ctr: [$(($ctr_var:ident, $ctr_fn:ident)),* $(,)?],
        stream_ofb: [$(($ofb_var:ident, $ofb_fn:ident)),* $(,)?],
        stream_special_rc4: [$(($rc4_var:ident, $rc4_fn:ident)),* $(,)?],
        stream_special_iv: [$(($siv_var:ident, $siv_fn:ident)),* $(,)?] $(,)?
    ) => {
        #[derive(Arbitrary, Debug)]
        #[allow(non_camel_case_types)]
        enum FuzzAction {
            $(
                $hash_var { data: Vec<u8> },
            )*
            $(
                $hash_chunked { data: Vec<u8>, split: u16 },
            )*
            $(
                $hvar_var {
                    data: Vec<u8>,
                    key: Option<Vec<u8>>,
                    key_len: u8,
                },
            )*
            $(
                $hvar_chunked {
                    data: Vec<u8>,
                    key: Option<Vec<u8>>,
                    key_len: u8,
                    split: u16,
                },
            )*
            $(
                $gcm_var {
                    key: Vec<u8>,
                    nonce: Vec<u8>,
                    data: Vec<u8>,
                    aad: Vec<u8>,
                },
            )*
            $(
                $ccm_var {
                    key: Vec<u8>,
                    nonce: [u8; 12],
                    data: Vec<u8>,
                    aad: Vec<u8>,
                },
            )*
            $(
                $eax_var {
                    key: Vec<u8>,
                    nonce: Vec<u8>,
                    data: Vec<u8>,
                    aad: Vec<u8>,
                },
            )*
            $(
                $ocb3_var {
                    key: Vec<u8>,
                    nonce: [u8; 12],
                    data: Vec<u8>,
                    aad: Vec<u8>,
                },
            )*
            $(
                $aspec_var {
                    key: Vec<u8>,
                    nonce: Vec<u8>,
                    data: Vec<u8>,
                    aad: Vec<u8>,
                },
            )*
            $(
                $cbc_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                },
            )*
            $(
                $cbcr_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                    rounds: Option<usize>,
                },
            )*
            $(
                $safer_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                    rounds: u8,
                },
            )*
            $(
                $desx_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                },
            )*
            $(
                $cfb_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                },
            )*
            $(
                $ctr_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                },
            )*
            $(
                $ofb_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                },
            )*
            $(
                $rc4_var {
                    key: Vec<u8>,
                    data: Vec<u8>,
                },
            )*
            $(
                $siv_var {
                    key: Vec<u8>,
                    iv: Vec<u8>,
                    data: Vec<u8>,
                },
            )*
        }

        fuzz_target!(|action: FuzzAction| {
            match action {
                $(
                    FuzzAction::$hash_var { data } => {
                        if let Ok(mut hasher) = EvpHash::$hash_fn() {
                            hasher.update(&data);
                            let _ = hasher.sum();
                        }
                    }
                )*
                $(
                    FuzzAction::$hash_chunked { data, split } => {
                        if let (Ok(mut whole), Ok(mut part)) = (
                            EvpHash::$hash_fn(),
                            EvpHash::$hash_fn(),
                        ) {
                            whole.update(&data);
                            let at = (split as usize) % (data.len() + 1);
                            part.update(&data[..at]);
                            part.update(&data[at..]);
                            assert_eq!(whole.sum(), part.sum(), "chunked digest mismatch");
                        }
                    }
                )*
                $(
                    FuzzAction::$hvar_var { data, key, key_len } => {
                        let k = key.as_deref();
                        if let Ok(mut hasher) = EvpHash::$hvar_fn(k, key_len as usize) {
                            hasher.update(&data);
                            let _ = hasher.sum();
                        }
                    }
                )*
                $(
                    FuzzAction::$hvar_chunked { data, key, key_len, split } => {
                        let k = key.as_deref();
                        if let (Ok(mut whole), Ok(mut part)) = (
                            EvpHash::$hvar_fn(k, key_len as usize),
                            EvpHash::$hvar_fn(k, key_len as usize),
                        ) {
                            whole.update(&data);
                            let at = (split as usize) % (data.len() + 1);
                            part.update(&data[..at]);
                            part.update(&data[at..]);
                            assert_eq!(whole.sum(), part.sum(), "chunked keyed digest mismatch");
                        }
                    }
                )*
                $(
                    FuzzAction::$gcm_var { key, nonce, data, aad } => {
                        if let Ok(cipher) = EvpAeadCipher::$gcm_fn(&key) {
                            let mut data_clone = data.clone();
                            if let Ok(tag) = cipher.seal_in_place_separate_tag(&mut data_clone, &nonce, &aad) {
                                let mut decrypted = data_clone.clone();
                                let res = cipher.open_in_place_separate_tag(&mut decrypted, &tag, &nonce, &aad);
                                if res.is_ok() {
                                    assert_eq!(data, decrypted);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$ccm_var { key, nonce, data, aad } => {
                        if let Ok(cipher) = EvpAeadCipher::$ccm_fn::<16, 12>(&key) {
                            let mut data_clone = data.clone();
                            if let Ok(tag) = cipher.seal_in_place_separate_tag(&mut data_clone, &nonce, &aad) {
                                let mut decrypted = data_clone.clone();
                                let res = cipher.open_in_place_separate_tag(&mut decrypted, &tag, &nonce, &aad);
                                if res.is_ok() {
                                    assert_eq!(data, decrypted);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$eax_var { key, nonce, data, aad } => {
                        if let Ok(cipher) = EvpAeadCipher::$eax_fn::<16>(&key, nonce.len()) {
                            let mut data_clone = data.clone();
                            if let Ok(tag) = cipher.seal_in_place_separate_tag(&mut data_clone, &nonce, &aad) {
                                let mut decrypted = data_clone.clone();
                                let res = cipher.open_in_place_separate_tag(&mut decrypted, &tag, &nonce, &aad);
                                if res.is_ok() {
                                    assert_eq!(data, decrypted);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$ocb3_var { key, nonce, data, aad } => {
                        if let Ok(cipher) = EvpAeadCipher::$ocb3_fn::<16, 12>(&key) {
                            let mut data_clone = data.clone();
                            if let Ok(tag) = cipher.seal_in_place_separate_tag(&mut data_clone, &nonce, &aad) {
                                let mut decrypted = data_clone.clone();
                                let res = cipher.open_in_place_separate_tag(&mut decrypted, &tag, &nonce, &aad);
                                if res.is_ok() {
                                    assert_eq!(data, decrypted);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$aspec_var { key, nonce, data, aad } => {
                        if let Ok(cipher) = EvpAeadCipher::$aspec_fn(&key) {
                            let mut data_clone = data.clone();
                            if let Ok(tag) = cipher.seal_in_place_separate_tag(&mut data_clone, &nonce, &aad) {
                                let mut decrypted = data_clone.clone();
                                let res = cipher.open_in_place_separate_tag(&mut decrypted, &tag, &nonce, &aad);
                                if res.is_ok() {
                                    assert_eq!(data, decrypted);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$cbc_var { key, iv, data } => {
                        if let Ok(mut cipher) = EvpBlockCipher::$cbc_fn(&key, &iv) {
                            let mut inout = data.clone();
                            if cipher.encrypt_alloc(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpBlockCipher::$cbc_fn(&key, &iv) {
                                    let _ = dec_cipher.decrypt_alloc(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$cbcr_var { key, iv, data, rounds } => {
                        if let Ok(mut cipher) = EvpBlockCipher::$cbcr_fn(&key, &iv, rounds) {
                            let mut inout = data.clone();
                            if cipher.encrypt_alloc(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpBlockCipher::$cbcr_fn(&key, &iv, rounds) {
                                    let _ = dec_cipher.decrypt_alloc(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$safer_var { key, iv, data, rounds } => {
                        if let Ok(mut cipher) = EvpBlockCipher::$safer_fn(&key, &iv, rounds) {
                            let mut inout = data.clone();
                            if cipher.encrypt_alloc(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpBlockCipher::$safer_fn(&key, &iv, rounds) {
                                    let _ = dec_cipher.decrypt_alloc(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$desx_var { key, iv, data } => {
                        if let Ok(mut cipher) = EvpBlockCipher::$desx_fn(&key, &iv) {
                            let mut inout = data.clone();
                            if cipher.encrypt_alloc(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpBlockCipher::$desx_fn(&key, &iv) {
                                    let _ = dec_cipher.decrypt_alloc(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$cfb_var { key, iv, data } => {
                        if let Ok(mut cipher) = EvpStreamCipher::$cfb_fn(&key, &iv) {
                            let mut inout = data.clone();
                            if cipher.encrypt(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpStreamCipher::$cfb_fn(&key, &iv) {
                                    let _ = dec_cipher.decrypt(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$ctr_var { key, iv, data } => {
                        if let Ok(mut cipher) = EvpStreamCipher::$ctr_fn(&key, &iv) {
                            let mut inout = data.clone();
                            if cipher.encrypt(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpStreamCipher::$ctr_fn(&key, &iv) {
                                    let _ = dec_cipher.decrypt(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$ofb_var { key, iv, data } => {
                        if let Ok(mut cipher) = EvpStreamCipher::$ofb_fn(&key, &iv) {
                            let mut inout = data.clone();
                            if cipher.encrypt(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpStreamCipher::$ofb_fn(&key, &iv) {
                                    let _ = dec_cipher.decrypt(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$rc4_var { key, data } => {
                        if let Ok(mut cipher) = EvpStreamCipher::$rc4_fn(&key) {
                            let mut inout = data.clone();
                            if cipher.encrypt(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpStreamCipher::$rc4_fn(&key) {
                                    let _ = dec_cipher.decrypt(&mut inout);
                                }
                            }
                        }
                    }
                )*
                $(
                    FuzzAction::$siv_var { key, iv, data } => {
                        if let Ok(mut cipher) = EvpStreamCipher::$siv_fn(&key, &iv) {
                            let mut inout = data.clone();
                            if cipher.encrypt(&mut inout).is_ok() {
                                if let Ok(mut dec_cipher) = EvpStreamCipher::$siv_fn(&key, &iv) {
                                    let _ = dec_cipher.decrypt(&mut inout);
                                }
                            }
                        }
                    }
                )*
            }
        });
    };
}

define_fuzz_actions!(
    hashes: [
        (HashMd2, HashChunkedMd2, new_md2),
        (HashMd4, HashChunkedMd4, new_md4),
        (HashMd5, HashChunkedMd5, new_md5),
        (HashSha1, HashChunkedSha1, new_sha1),
        (HashSha224, HashChunkedSha224, new_sha224),
        (HashSha256, HashChunkedSha256, new_sha256),
        (HashSha384, HashChunkedSha384, new_sha384),
        (HashSha512, HashChunkedSha512, new_sha512),
        (HashSha512_224, HashChunkedSha512_224, new_sha512_224),
        (HashSha512_256, HashChunkedSha512_256, new_sha512_256),
        (HashSha3_224, HashChunkedSha3_224, new_sha3_224),
        (HashSha3_256, HashChunkedSha3_256, new_sha3_256),
        (HashSha3_384, HashChunkedSha3_384, new_sha3_384),
        (HashSha3_512, HashChunkedSha3_512, new_sha3_512),
        (HashShake128, HashChunkedShake128, new_shake128),
        (HashShake256, HashChunkedShake256, new_shake256),
        (HashSm3, HashChunkedSm3, new_sm3),
        (HashMd5_Sha1, HashChunkedMd5_Sha1, new_md5_sha1),
        (HashRipemd160, HashChunkedRipemd160, new_ripemd160),
        (HashMdc2, HashChunkedMdc2, new_mdc2),
        (HashWhirlpool, HashChunkedWhirlpool, new_whirlpool),
    ],
    hashes_var: [
        (HashBlake2s, HashChunkedBlake2s, new_blake2s),
        (HashBlake2b, HashChunkedBlake2b, new_blake2b),
    ],
    aead_gcm: [
        (AesGcm, new_aes_gcm),
        (AriaGcm, new_aria_gcm),
        (BlowfishGcm, new_blowfish_gcm),
        (Cast5Gcm, new_cast5_gcm),
        (DesGcm, new_des_gcm),
        (TripleDesGcm, new_tripledes_gcm),
        (TeaGcm, new_tea_gcm),
        (TwofishGcm, new_twofish_gcm),
        (XteaGcm, new_xtea_gcm),
        (IdeaGcm, new_idea_gcm),
        (Rc6Gcm, new_rc6_gcm),
        (Sm4Gcm, new_sm4_gcm),
        (SkipjackGcm, new_skipjack_gcm),
        (KasumiGcm, new_kasumi_gcm),
        (KseedGcm, new_kseed_gcm),
        (AnubisGcm, new_anubis_gcm),
        (NoekeonGcm, new_noekeon_gcm),
        (KhazadGcm, new_khazad_gcm),
        (SerpentGcm, new_serpent_gcm),
    ],
    aead_ccm: [
        (AesCcm, new_aes_ccm),
        (AriaCcm, new_aria_ccm),
        (BlowfishCcm, new_blowfish_ccm),
        (Cast5Ccm, new_cast5_ccm),
        (DesCcm, new_des_ccm),
        (TripleDesCcm, new_tripledes_ccm),
        (TeaCcm, new_tea_ccm),
        (TwofishCcm, new_twofish_ccm),
        (XteaCcm, new_xtea_ccm),
        (IdeaCcm, new_idea_ccm),
        (Rc6Ccm, new_rc6_ccm),
        (Sm4Ccm, new_sm4_ccm),
        (SkipjackCcm, new_skipjack_ccm),
        (KasumiCcm, new_kasumi_ccm),
        (KseedCcm, new_kseed_ccm),
        (AnubisCcm, new_anubis_ccm),
        (NoekeonCcm, new_noekeon_ccm),
        (KhazadCcm, new_khazad_ccm),
        (SerpentCcm, new_serpent_ccm),
    ],
    aead_eax: [
        (AesEax, new_aes_eax),
        (AriaEax, new_aria_eax),
        (BlowfishEax, new_blowfish_eax),
        (Cast5Eax, new_cast5_eax),
        (DesEax, new_des_eax),
        (TripleDesEax, new_tripledes_eax),
        (TeaEax, new_tea_eax),
        (TwofishEax, new_twofish_eax),
        (XteaEax, new_xtea_eax),
        (IdeaEax, new_idea_eax),
        (Rc6Eax, new_rc6_eax),
        (Sm4Eax, new_sm4_eax),
        (SkipjackEax, new_skipjack_eax),
        (KasumiEax, new_kasumi_eax),
        (KseedEax, new_kseed_eax),
        (AnubisEax, new_anubis_eax),
        (NoekeonEax, new_noekeon_eax),
        (KhazadEax, new_khazad_eax),
        (SerpentEax, new_serpent_eax),
    ],
    // OCB3 asserts on non-128-bit block ciphers, so only 128-bit members
    // that are exposed as fixed-key AEADs (Camellia is rounds-parameterized).
    aead_ocb3: [
        (AesOcb3, new_aes_ocb3),
        (AriaOcb3, new_aria_ocb3),
        (Rc6Ocb3, new_rc6_ocb3),
        (Sm4Ocb3, new_sm4_ocb3),
        (SerpentOcb3, new_serpent_ocb3),
        (TwofishOcb3, new_twofish_ocb3),
        (NoekeonOcb3, new_noekeon_ocb3),
        (AnubisOcb3, new_anubis_ocb3),
        (KseedOcb3, new_kseed_ocb3),
    ],
    aead_special: [
        (ChaCha20_Poly1305, new_chacha20_poly1305),
        (XChaCha20_Poly1305, new_xchacha20_poly1305),
        (Aes_Gcm_Siv, new_aes_gcm_siv),
        (Ascon_Aead128, new_ascon_aead128),
        (Aes_Siv, new_aes_siv),
    ],
    block_cbc: [
        (AesCbc, new_aes_cbc),
        (AriaCbc, new_aria_cbc),
        (BlowfishCbc, new_blowfish_cbc),
        (Cast5Cbc, new_cast5_cbc),
        (DesCbc, new_des_cbc),
        (TripleDesCbc, new_tripledes_cbc),
        (TeaCbc, new_tea_cbc),
        (TwofishCbc, new_twofish_cbc),
        (XteaCbc, new_xtea_cbc),
        (IdeaCbc, new_idea_cbc),
        (Rc6Cbc, new_rc6_cbc),
        (Sm4Cbc, new_sm4_cbc),
        (SkipjackCbc, new_skipjack_cbc),
        (KasumiCbc, new_kasumi_cbc),
        (KseedCbc, new_kseed_cbc),
        (AnubisCbc, new_anubis_cbc),
        (NoekeonCbc, new_noekeon_cbc),
        (KhazadCbc, new_khazad_cbc),
        (SerpentCbc, new_serpent_cbc),
    ],
    block_cbc_rounds: [
        (Rc2Cbc, new_rc2_cbc),
        (Rc5Cbc, new_rc5_cbc),
        (CamelliaCbc, new_camellia_cbc),
        (Multi2Cbc, new_multi2_cbc),
    ],
    block_cbc_safer: [
        (Safer_K64Cbc, new_safer_k64_cbc),
        (Safer_Sk64Cbc, new_safer_sk64_cbc),
        (Safer_K128Cbc, new_safer_k128_cbc),
        (Safer_Sk128Cbc, new_safer_sk128_cbc),
    ],
    block_cbc_desx: [
        (DesxCbc, new_desx_cbc),
    ],
    stream_cfb: [
        (AesCfb, new_aes_cfb),
        (AriaCfb, new_aria_cfb),
        (BlowfishCfb, new_blowfish_cfb),
        (Cast5Cfb, new_cast5_cfb),
        (DesCfb, new_des_cfb),
        (TripleDesCfb, new_tripledes_cfb),
        (TeaCfb, new_tea_cfb),
        (TwofishCfb, new_twofish_cfb),
        (XteaCfb, new_xtea_cfb),
        (IdeaCfb, new_idea_cfb),
        (Rc6Cfb, new_rc6_cfb),
        (Sm4Cfb, new_sm4_cfb),
        (SkipjackCfb, new_skipjack_cfb),
        (KasumiCfb, new_kasumi_cfb),
        (KseedCfb, new_kseed_cfb),
        (AnubisCfb, new_anubis_cfb),
        (NoekeonCfb, new_noekeon_cfb),
        (KhazadCfb, new_khazad_cfb),
        (SerpentCfb, new_serpent_cfb),
    ],
    stream_ctr: [
        (AesCtr, new_aes_ctr),
        (AriaCtr, new_aria_ctr),
        (BlowfishCtr, new_blowfish_ctr),
        (Cast5Ctr, new_cast5_ctr),
        (DesCtr, new_des_ctr),
        (TripleDesCtr, new_tripledes_ctr),
        (TeaCtr, new_tea_ctr),
        (TwofishCtr, new_twofish_ctr),
        (XteaCtr, new_xtea_ctr),
        (IdeaCtr, new_idea_ctr),
        (Rc6Ctr, new_rc6_ctr),
        (Sm4Ctr, new_sm4_ctr),
        (SkipjackCtr, new_skipjack_ctr),
        (KasumiCtr, new_kasumi_ctr),
        (KseedCtr, new_kseed_ctr),
        (AnubisCtr, new_anubis_ctr),
        (NoekeonCtr, new_noekeon_ctr),
        (KhazadCtr, new_khazad_ctr),
        (SerpentCtr, new_serpent_ctr),
    ],
    stream_ofb: [
        (AesOfb, new_aes_ofb),
        (AriaOfb, new_aria_ofb),
        (BlowfishOfb, new_blowfish_ofb),
        (Cast5Ofb, new_cast5_ofb),
        (DesOfb, new_des_ofb),
        (TripleDesOfb, new_tripledes_ofb),
        (TeaOfb, new_tea_ofb),
        (TwofishOfb, new_twofish_ofb),
        (XteaOfb, new_xtea_ofb),
        (IdeaOfb, new_idea_ofb),
        (Rc6Ofb, new_rc6_ofb),
        (Sm4Ofb, new_sm4_ofb),
        (SkipjackOfb, new_skipjack_ofb),
        (KasumiOfb, new_kasumi_ofb),
        (KseedOfb, new_kseed_ofb),
        (AnubisOfb, new_anubis_ofb),
        (NoekeonOfb, new_noekeon_ofb),
        (KhazadOfb, new_khazad_ofb),
        (SerpentOfb, new_serpent_ofb),
    ],
    stream_special_rc4: [
        (Rc4, new_rc4),
    ],
    stream_special_iv: [
        (Salsa20, new_salsa20),
        (Chacha20, new_chacha20),
        (Rabbit, new_rabbit),
        (Sosemanuk, new_sosemanuk),
        (Sober128, new_sober128),
    ],
);
