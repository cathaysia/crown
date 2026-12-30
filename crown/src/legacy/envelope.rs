//! Extension traits exposing legacy/broken algorithm constructors on `Evp*` types.
//!
//! These constructors are intentionally isolated behind traits in `crown::legacy::envelope`
//! so that callers must explicitly import them instead of seeing broken algorithms
//! alongside modern defaults.

use crate::aead::ccm::Ccm;
use crate::aead::eax::Eax;
use crate::aead::gcm::Gcm;
use crate::aead::ocb3::Ocb3;
use crate::block::aes::Aes;
use crate::block::anubis::Anubis;
use crate::block::aria::Aria;
use crate::block::blowfish::Blowfish;
use crate::block::camellia::Camellia;
use crate::block::cast5::Cast5;
use crate::block::des::{Des, Desx, TripleDes};
use crate::block::idea::Idea;
use crate::block::kasumi::Kasumi;
use crate::block::khazad::Khazad;
use crate::block::kseed::Kseed;
use crate::block::multi2::Multi2;
use crate::block::noekeon::Noekeon;
use crate::block::rc2::Rc2;
use crate::block::rc5::Rc5;
use crate::block::rc6::Rc6;
use crate::block::safer::Safer;
use crate::block::serpent::Serpent;
use crate::block::skipjack::Skipjack;
use crate::block::sm4::Sm4;
use crate::block::tea::Tea;
use crate::block::twofish::Twofish;
use crate::block::xtea::Xtea;
use crate::envelope::{EvpAeadCipher, EvpHash};
use crate::error::{CryptoError, CryptoResult};
use crate::hazmat::envelope::{EvpBlockCipher, EvpStreamCipher};
use crate::modes::cbc::Cbc;
use crate::modes::cfb::Cfb;
use crate::modes::ctr::Ctr;
use crate::modes::ofb::Ofb;
use crate::padding::Pkcs7;
use crate::stream::rabbit::Rabbit;
use crate::stream::rc4::Rc4;
use crate::stream::sober128::Sober128;
use crate::stream::sosemanuk::Sosemanuk;
use alloc::boxed::Box;

mod private {
    pub trait Sealed {}
    impl Sealed for crate::envelope::EvpHash {}
    impl Sealed for crate::envelope::EvpAeadCipher {}
    impl Sealed for crate::hazmat::envelope::EvpBlockCipher {}
    impl Sealed for crate::hazmat::envelope::EvpStreamCipher {}
}

macro_rules! decl_legacy_hash_ext {
    ([$(($new_fn:ident, $hmac_fn:ident, $internal_fn:ident, $internal_hmac_fn:ident)),* $(,)?]) => {
        /// Extension constructors on [`EvpHash`] for legacy and broken hash algorithms.
        pub trait EvpHashLegacyExt: private::Sealed + Sized {
            $(
                /// Create a legacy digest state (broken/obsolete; interoperability only).
                fn $new_fn() -> CryptoResult<Self>;

                /// Create a keyed HMAC state backed by a legacy digest.
                fn $hmac_fn(key: &[u8]) -> CryptoResult<Self>;
            )*
        }

        impl EvpHashLegacyExt for EvpHash {
            $(
                fn $new_fn() -> CryptoResult<Self> {
                    Self::$internal_fn()
                }

                fn $hmac_fn(key: &[u8]) -> CryptoResult<Self> {
                    Self::$internal_hmac_fn(key)
                }
            )*
        }
    };
}

decl_legacy_hash_ext!([
    (
        new_md2,
        new_md2_hmac,
        new_md2_internal,
        new_md2_hmac_internal
    ),
    (
        new_md4,
        new_md4_hmac,
        new_md4_internal,
        new_md4_hmac_internal
    ),
    (
        new_md5,
        new_md5_hmac,
        new_md5_internal,
        new_md5_hmac_internal
    ),
    (
        new_md5_sha1,
        new_md5_sha1_hmac,
        new_md5_sha1_internal,
        new_md5_sha1_hmac_internal
    ),
    (
        new_mdc2,
        new_mdc2_hmac,
        new_mdc2_internal,
        new_mdc2_hmac_internal
    ),
    (
        new_ripemd160,
        new_ripemd160_hmac,
        new_ripemd160_internal,
        new_ripemd160_hmac_internal
    ),
    (
        new_whirlpool,
        new_whirlpool_hmac,
        new_whirlpool_internal,
        new_whirlpool_hmac_internal
    ),
]);

macro_rules! decl_legacy_aead_ext {
    (
        basic: [$(($gcm_fn:ident, $ocb3_fn:ident, $ccm_fn:ident, $eax_fn:ident, $basic:ident)),* $(,)?],
        rounds: [$(($rc_gcm_fn:ident, $rc_ccm_fn:ident, $rc_eax_fn:ident, $rc:ident)),* $(,)?] $(,)?
    ) => {
        /// Extension constructors on [`EvpAeadCipher`] backed by legacy block ciphers.
        pub trait EvpAeadLegacyExt: private::Sealed + Sized {
            $(
                /// Create a GCM AEAD cipher instance backed by a legacy block cipher.
                fn $gcm_fn(key: &[u8]) -> CryptoResult<Self>;
                /// Create an OCB3 AEAD cipher instance backed by a legacy block cipher.
                fn $ocb3_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                ) -> CryptoResult<Self>;
                /// Create a CCM AEAD cipher instance backed by a legacy block cipher.
                fn $ccm_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                ) -> CryptoResult<Self>;
                /// Create an EAX AEAD cipher instance backed by a legacy block cipher.
                fn $eax_fn<const TAG_SIZE: usize>(
                    key: &[u8],
                    nonce_size: usize,
                ) -> CryptoResult<Self>;
            )*
            $(
                /// Create a GCM AEAD cipher instance with optional round count.
                fn $rc_gcm_fn(key: &[u8], rounds: Option<usize>) -> CryptoResult<Self>;
                /// Create a CCM AEAD cipher instance with optional round count.
                fn $rc_ccm_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
                /// Create an EAX AEAD cipher instance with optional round count.
                fn $rc_eax_fn<const TAG_SIZE: usize>(
                    key: &[u8],
                    nonce_size: usize,
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
            )*
        }

        impl EvpAeadLegacyExt for EvpAeadCipher {
            $(
                fn $gcm_fn(key: &[u8]) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_gcm()?))
                }
                fn $ocb3_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                ) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_ocb3::<TAG_SIZE, NONCE_SIZE>()?))
                }
                fn $ccm_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                ) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_ccm::<TAG_SIZE, NONCE_SIZE>()?))
                }
                fn $eax_fn<const TAG_SIZE: usize>(
                    key: &[u8],
                    nonce_size: usize,
                ) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_eax::<TAG_SIZE>(nonce_size)?))
                }
            )*
            $(
                fn $rc_gcm_fn(key: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                    Ok(Self::new_impl($rc::new(key, rounds)?.to_gcm()?))
                }
                fn $rc_ccm_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self> {
                    Ok(Self::new_impl($rc::new(key, rounds)?.to_ccm::<TAG_SIZE, NONCE_SIZE>()?))
                }
                fn $rc_eax_fn<const TAG_SIZE: usize>(
                    key: &[u8],
                    nonce_size: usize,
                    rounds: Option<usize>,
                ) -> CryptoResult<Self> {
                    Ok(Self::new_impl($rc::new(key, rounds)?.to_eax::<TAG_SIZE>(nonce_size)?))
                }
            )*
        }
    };
}

decl_legacy_aead_ext!(
    basic: [
        (new_blowfish_gcm, new_blowfish_ocb3, new_blowfish_ccm, new_blowfish_eax, Blowfish),
        (new_cast5_gcm, new_cast5_ocb3, new_cast5_ccm, new_cast5_eax, Cast5),
        (new_des_gcm, new_des_ocb3, new_des_ccm, new_des_eax, Des),
        (new_tripledes_gcm, new_tripledes_ocb3, new_tripledes_ccm, new_tripledes_eax, TripleDes),
        (new_tea_gcm, new_tea_ocb3, new_tea_ccm, new_tea_eax, Tea),
        (new_xtea_gcm, new_xtea_ocb3, new_xtea_ccm, new_xtea_eax, Xtea),
        (new_idea_gcm, new_idea_ocb3, new_idea_ccm, new_idea_eax, Idea),
        (new_rc6_gcm, new_rc6_ocb3, new_rc6_ccm, new_rc6_eax, Rc6),
        (new_skipjack_gcm, new_skipjack_ocb3, new_skipjack_ccm, new_skipjack_eax, Skipjack),
        (new_kasumi_gcm, new_kasumi_ocb3, new_kasumi_ccm, new_kasumi_eax, Kasumi),
        (new_kseed_gcm, new_kseed_ocb3, new_kseed_ccm, new_kseed_eax, Kseed),
        (new_anubis_gcm, new_anubis_ocb3, new_anubis_ccm, new_anubis_eax, Anubis),
        (new_noekeon_gcm, new_noekeon_ocb3, new_noekeon_ccm, new_noekeon_eax, Noekeon),
        (new_khazad_gcm, new_khazad_ocb3, new_khazad_ccm, new_khazad_eax, Khazad),
    ],
    rounds: [
        (new_rc2_gcm, new_rc2_ccm, new_rc2_eax, Rc2),
        (new_rc5_gcm, new_rc5_ccm, new_rc5_eax, Rc5),
        (new_multi2_gcm, new_multi2_ccm, new_multi2_eax, Multi2),
    ],
);

macro_rules! decl_legacy_block_ext {
    (
        basic: [$(($fn_name:ident, $name:ident)),* $(,)?],
        rounds: [$(($rc_fn_name:ident, $rc:ident)),* $(,)?] $(,)?
    ) => {
        /// Extension constructors on [`EvpBlockCipher`] for legacy block ciphers.
        pub trait EvpBlockLegacyExt: private::Sealed + Sized {
            $(
                /// Create a PKCS#7-padded CBC cipher instance backed by a legacy block cipher.
                fn $fn_name(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
            )*
            $(
                /// Create a PKCS#7-padded CBC cipher instance with optional round count.
                fn $rc_fn_name(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
            )*

            /// Create a PKCS#7-padded SAFER K-64 CBC cipher instance.
            fn new_safer_k64_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self>;
            /// Create a PKCS#7-padded SAFER SK-64 CBC cipher instance.
            fn new_safer_sk64_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self>;
            /// Create a PKCS#7-padded SAFER K-128 CBC cipher instance.
            fn new_safer_k128_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self>;
            /// Create a PKCS#7-padded SAFER SK-128 CBC cipher instance.
            fn new_safer_sk128_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self>;
            /// DES-X CBC. Key is 24 bytes: `k1 (8) || k2 (8) || DES key (8)`.
            fn new_desx_cbc(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
        }

        impl EvpBlockLegacyExt for EvpBlockCipher {
            $(
                fn $fn_name(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    Self::new_impl(
                        $name::new(key)?.to_cbc_enc(iv)?,
                        $name::new(key)?.to_cbc_dec(iv)?,
                        Box::new(Pkcs7),
                    )
                }
            )*
            $(
                fn $rc_fn_name(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self> {
                    Self::new_impl(
                        $rc::new(key, rounds)?.to_cbc_enc(iv)?,
                        $rc::new(key, rounds)?.to_cbc_dec(iv)?,
                        Box::new(Pkcs7),
                    )
                }
            )*

            fn new_safer_k64_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
                Self::new_impl(
                    Safer::new_k64(key, rounds)?.to_cbc_enc(iv)?,
                    Safer::new_k64(key, rounds)?.to_cbc_dec(iv)?,
                    Box::new(Pkcs7),
                )
            }
            fn new_safer_sk64_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
                Self::new_impl(
                    Safer::new_sk64(key, rounds)?.to_cbc_enc(iv)?,
                    Safer::new_sk64(key, rounds)?.to_cbc_dec(iv)?,
                    Box::new(Pkcs7),
                )
            }
            fn new_safer_k128_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
                Self::new_impl(
                    Safer::new_k128(key, rounds)?.to_cbc_enc(iv)?,
                    Safer::new_k128(key, rounds)?.to_cbc_dec(iv)?,
                    Box::new(Pkcs7),
                )
            }
            fn new_safer_sk128_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
                Self::new_impl(
                    Safer::new_sk128(key, rounds)?.to_cbc_enc(iv)?,
                    Safer::new_sk128(key, rounds)?.to_cbc_dec(iv)?,
                    Box::new(Pkcs7),
                )
            }
            fn new_desx_cbc(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                if key.len() != 24 {
                    return Err(CryptoError::InvalidKeySize {
                        expected: "24",
                        actual: key.len(),
                    });
                }
                let mut k1 = zeroize::Zeroizing::new([0u8; 8]);
                let mut k2 = zeroize::Zeroizing::new([0u8; 8]);
                let mut dk = zeroize::Zeroizing::new([0u8; 8]);
                k1.copy_from_slice(&key[0..8]);
                k2.copy_from_slice(&key[8..16]);
                dk.copy_from_slice(&key[16..24]);
                let enc = Desx::new(&k1, &k2, &dk)?;
                let dec = Desx::new(&k1, &k2, &dk)?;
                Self::new_impl(enc.to_cbc_enc(iv)?, dec.to_cbc_dec(iv)?, Box::new(Pkcs7))
            }
        }
    };
}

decl_legacy_block_ext!(
    basic: [
        (new_blowfish_cbc, Blowfish),
        (new_cast5_cbc, Cast5),
        (new_des_cbc, Des),
        (new_tripledes_cbc, TripleDes),
        (new_tea_cbc, Tea),
        (new_xtea_cbc, Xtea),
        (new_idea_cbc, Idea),
        (new_rc6_cbc, Rc6),
        (new_skipjack_cbc, Skipjack),
        (new_kasumi_cbc, Kasumi),
        (new_kseed_cbc, Kseed),
        (new_anubis_cbc, Anubis),
        (new_noekeon_cbc, Noekeon),
        (new_khazad_cbc, Khazad),
    ],
    rounds: [
        (new_rc2_cbc, Rc2),
        (new_rc5_cbc, Rc5),
        (new_multi2_cbc, Multi2),
    ],
);

macro_rules! decl_legacy_stream_ext {
    (
        ctr_basic: [$(($ctr_fn:ident, $ctr_basic:ident)),* $(,)?],
        ctr_rounds: [$(($rc_ctr_fn:ident, $ctr_rc:ident)),* $(,)?],
        fb_basic: [$(($cfb_fn:ident, $ofb_fn:ident, $fb_basic:ident)),* $(,)?],
        fb_rounds: [$(($rc_cfb_fn:ident, $rc_ofb_fn:ident, $fb_rc:ident)),* $(,)?] $(,)?
    ) => {
        /// Extension constructors on [`EvpStreamCipher`] for legacy stream ciphers and CFB/OFB modes.
        pub trait EvpStreamLegacyExt: private::Sealed + Sized {
            $(
                /// Create a CTR-mode stream cipher instance backed by a legacy block cipher.
                fn $ctr_fn(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
            )*
            $(
                /// Create a CTR-mode stream cipher instance with optional round count.
                fn $rc_ctr_fn(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
            )*
            $(
                /// Create a legacy CFB-mode stream cipher instance.
                fn $cfb_fn(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
                /// Create a legacy OFB-mode stream cipher instance.
                fn $ofb_fn(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
            )*
            $(
                /// Create a legacy CFB-mode stream cipher instance with optional round count.
                fn $rc_cfb_fn(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
                /// Create a legacy OFB-mode stream cipher instance with optional round count.
                fn $rc_ofb_fn(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
            )*

            /// Create an RC4 stream cipher instance.
            fn new_rc4(key: &[u8]) -> CryptoResult<Self>;
            /// Create a Rabbit stream cipher instance.
            fn new_rabbit(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
            /// Create a Sosemanuk stream cipher instance.
            fn new_sosemanuk(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
            /// Create a SOBER-128 stream cipher instance.
            fn new_sober128(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
        }

        impl EvpStreamLegacyExt for EvpStreamCipher {
            $(
                fn $ctr_fn(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    Self::new_impl($ctr_basic::new(key)?.to_ctr(iv)?)
                }
            )*
            $(
                fn $rc_ctr_fn(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self> {
                    Self::new_impl($ctr_rc::new(key, rounds)?.to_ctr(iv)?)
                }
            )*
            $(
                fn $cfb_fn(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    Self::new_cfb_mode(
                        $fb_basic::new(key)?.to_cfb_encryptor(iv)?,
                        $fb_basic::new(key)?.to_cfb_decryptor(iv)?,
                    )
                }
                fn $ofb_fn(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    Self::new_impl($fb_basic::new(key)?.to_ofb(iv)?)
                }
            )*
            $(
                fn $rc_cfb_fn(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self> {
                    Self::new_cfb_mode(
                        $fb_rc::new(key, rounds)?.to_cfb_encryptor(iv)?,
                        $fb_rc::new(key, rounds)?.to_cfb_decryptor(iv)?,
                    )
                }
                fn $rc_ofb_fn(
                    key: &[u8],
                    iv: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self> {
                    Self::new_impl($fb_rc::new(key, rounds)?.to_ofb(iv)?)
                }
            )*

            fn new_rc4(key: &[u8]) -> CryptoResult<Self> {
                Self::new_impl(Rc4::new(key)?)
            }
            fn new_rabbit(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                let iv = if iv.is_empty() { None } else { Some(iv) };
                Self::new_impl(Rabbit::new(key, iv)?)
            }
            fn new_sosemanuk(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                let mut cipher = Sosemanuk::new(key)?;
                cipher.set_iv(iv)?;
                Self::new_impl(cipher)
            }
            fn new_sober128(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                let mut cipher = Sober128::new(key)?;
                cipher.set_iv(iv)?;
                Self::new_impl(cipher)
            }
        }
    };
}

decl_legacy_stream_ext!(
    ctr_basic: [
        (new_blowfish_ctr, Blowfish),
        (new_cast5_ctr, Cast5),
        (new_des_ctr, Des),
        (new_tripledes_ctr, TripleDes),
        (new_tea_ctr, Tea),
        (new_xtea_ctr, Xtea),
        (new_idea_ctr, Idea),
        (new_rc6_ctr, Rc6),
        (new_skipjack_ctr, Skipjack),
        (new_kasumi_ctr, Kasumi),
        (new_kseed_ctr, Kseed),
        (new_anubis_ctr, Anubis),
        (new_noekeon_ctr, Noekeon),
        (new_khazad_ctr, Khazad),
    ],
    ctr_rounds: [
        (new_rc2_ctr, Rc2),
        (new_rc5_ctr, Rc5),
        (new_multi2_ctr, Multi2),
    ],
    fb_basic: [
        (new_aes_cfb, new_aes_ofb, Aes),
        (new_aria_cfb, new_aria_ofb, Aria),
        (new_blowfish_cfb, new_blowfish_ofb, Blowfish),
        (new_cast5_cfb, new_cast5_ofb, Cast5),
        (new_des_cfb, new_des_ofb, Des),
        (new_tripledes_cfb, new_tripledes_ofb, TripleDes),
        (new_tea_cfb, new_tea_ofb, Tea),
        (new_twofish_cfb, new_twofish_ofb, Twofish),
        (new_xtea_cfb, new_xtea_ofb, Xtea),
        (new_idea_cfb, new_idea_ofb, Idea),
        (new_rc6_cfb, new_rc6_ofb, Rc6),
        (new_sm4_cfb, new_sm4_ofb, Sm4),
        (new_skipjack_cfb, new_skipjack_ofb, Skipjack),
        (new_kasumi_cfb, new_kasumi_ofb, Kasumi),
        (new_kseed_cfb, new_kseed_ofb, Kseed),
        (new_anubis_cfb, new_anubis_ofb, Anubis),
        (new_noekeon_cfb, new_noekeon_ofb, Noekeon),
        (new_khazad_cfb, new_khazad_ofb, Khazad),
        (new_serpent_cfb, new_serpent_ofb, Serpent),
    ],
    fb_rounds: [
        (new_rc2_cfb, new_rc2_ofb, Rc2),
        (new_rc5_cfb, new_rc5_ofb, Rc5),
        (new_camellia_cfb, new_camellia_ofb, Camellia),
        (new_multi2_cfb, new_multi2_ofb, Multi2),
    ],
);
