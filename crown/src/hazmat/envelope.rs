//! Unauthenticated dynamic-dispatch wrappers and hazmat `Evp*` constructor extensions.
//!
//! Import the `*HazmatExt` traits from this module when you deliberately need
//! specialized or misuse-prone algorithms via [`crate::envelope`] types:
//!
//! ```rust
//! use crown::envelope::EvpHash;
//! use crown::hazmat::envelope::EvpHashHazmatExt;
//!
//! let _sha1 = EvpHash::new_sha1()?;
//! # Ok::<(), crown::error::CryptoError>(())
//! ```

pub use crate::envelope::evp_block::EvpBlockCipher;
pub use crate::envelope::evp_misc::{
    aes_key_unwrap, aes_key_unwrap_padded, aes_key_wrap, aes_key_wrap_padded, ff1_decrypt,
    ff1_decrypt_decimal, ff1_encrypt, ff1_encrypt_decimal,
};
pub use crate::envelope::evp_stream::EvpStreamCipher;
pub use crate::envelope::evp_xts::EvpXts;

use crate::aead::ccm::Ccm;
use crate::aead::eax::Eax;
use crate::aead::ocb3::Ocb3;
use crate::block::aes::Aes;
use crate::block::aria::Aria;
use crate::block::camellia::Camellia;
use crate::block::serpent::Serpent;
use crate::block::sm4::Sm4;
use crate::block::twofish::Twofish;
use crate::envelope::{EvpAeadCipher, EvpHash, EvpMac};
use crate::error::CryptoResult;

mod private {
    pub trait Sealed {}
    impl Sealed for crate::envelope::EvpHash {}
    impl Sealed for crate::envelope::EvpMac {}
    impl Sealed for crate::envelope::EvpAeadCipher {}
}

/// Extension constructors on [`EvpHash`] for weak-collision interoperability hashes (SHA-1).
pub trait EvpHashHazmatExt: private::Sealed + Sized {
    /// Create a SHA-1 digest state (collision-broken; interoperability only).
    fn new_sha1() -> CryptoResult<Self>;

    /// Create a keyed HMAC-SHA-1 state.
    fn new_sha1_hmac(key: &[u8]) -> CryptoResult<Self>;
}

impl EvpHashHazmatExt for EvpHash {
    fn new_sha1() -> CryptoResult<Self> {
        Self::new_sha1_internal()
    }

    fn new_sha1_hmac(key: &[u8]) -> CryptoResult<Self> {
        Self::new_sha1_hmac_internal(key)
    }
}

/// Extension constructors on [`EvpMac`] for one-time / non-general-purpose MACs (GMAC, SipHash).
pub trait EvpMacHazmatExt: private::Sealed + Sized {
    /// SipHash-2-4. `key` is 16 bytes; `output_len` is 8 or 16.
    fn new_siphash(key: &[u8], output_len: usize) -> CryptoResult<Self>;

    /// AES-GMAC (one-time nonce-unique MAC). Key is 16/24/32 bytes, IV is 12 bytes.
    fn new_gmac_aes(key: &[u8], iv: &[u8]) -> CryptoResult<Self>;
}

impl EvpMacHazmatExt for EvpMac {
    fn new_siphash(key: &[u8], output_len: usize) -> CryptoResult<Self> {
        Self::new_siphash_internal(key, output_len)
    }

    fn new_gmac_aes(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        Self::new_gmac_aes_internal(key, iv)
    }
}

macro_rules! decl_hazmat_aead_ext {
    (
        basic: [$(($ocb3_fn:ident, $ccm_fn:ident, $eax_fn:ident, $basic:ident)),* $(,)?],
        rounds: [$(($rc_ccm_fn:ident, $rc_eax_fn:ident, $rc:ident)),* $(,)?] $(,)?
    ) => {
        /// Extension constructors on [`EvpAeadCipher`] for specialized AEAD modes (OCB3, CCM, EAX).
        pub trait EvpAeadHazmatExt: private::Sealed + Sized {
            $(
                /// Create an OCB3 AEAD cipher instance with `key`.
                fn $ocb3_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                ) -> CryptoResult<Self>;
                /// Create a CCM AEAD cipher instance with `key`.
                fn $ccm_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                ) -> CryptoResult<Self>;
                /// Create an EAX AEAD cipher instance with `key` and explicit `nonce_size`.
                fn $eax_fn<const TAG_SIZE: usize>(
                    key: &[u8],
                    nonce_size: usize,
                ) -> CryptoResult<Self>;
            )*
            $(
                /// Create a CCM AEAD cipher instance with `key` and optional round count.
                fn $rc_ccm_fn<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
                    key: &[u8],
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
                /// Create an EAX AEAD cipher instance with `key`, `nonce_size`, and optional round count.
                fn $rc_eax_fn<const TAG_SIZE: usize>(
                    key: &[u8],
                    nonce_size: usize,
                    rounds: Option<usize>,
                ) -> CryptoResult<Self>;
            )*
        }

        impl EvpAeadHazmatExt for EvpAeadCipher {
            $(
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

decl_hazmat_aead_ext!(
    basic: [
        (new_aes_ocb3, new_aes_ccm, new_aes_eax, Aes),
        (new_aria_ocb3, new_aria_ccm, new_aria_eax, Aria),
        (new_twofish_ocb3, new_twofish_ccm, new_twofish_eax, Twofish),
        (new_sm4_ocb3, new_sm4_ccm, new_sm4_eax, Sm4),
        (new_serpent_ocb3, new_serpent_ccm, new_serpent_eax, Serpent),
    ],
    rounds: [
        (new_camellia_ccm, new_camellia_eax, Camellia),
    ],
);
