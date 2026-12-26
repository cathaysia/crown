#![forbid(unsafe_code)]
//! RFC 9180 HPKE Key Derivation Functions (Section 4 & Section 7.2).

use alloc::vec;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha256::new256;
use crate::hash::sha512::{new384, new512};
use crate::kdf::hkdf::{self, Hkdf};

/// RFC 9180 version label prepended to all labeled KDF inputs.
const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";

/// HPKE Key Derivation Function identifiers (RFC 9180 Section 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum KdfId {
    /// HKDF-SHA256 (`0x0001`).
    HkdfSha256 = 0x0001,
    /// HKDF-SHA384 (`0x0002`).
    HkdfSha384 = 0x0002,
    /// HKDF-SHA512 (`0x0003`).
    HkdfSha512 = 0x0003,
}

impl KdfId {
    /// Wire identifier (`kdf_id`) per RFC 9180 Section 7.2.
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Decode a wire KDF identifier.
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::HkdfSha256),
            0x0002 => Some(Self::HkdfSha384),
            0x0003 => Some(Self::HkdfSha512),
            _ => None,
        }
    }

    /// Hash/PRK output length `Nh` in bytes.
    pub const fn n_h(self) -> usize {
        match self {
            Self::HkdfSha256 => 32,
            Self::HkdfSha384 => 48,
            Self::HkdfSha512 => 64,
        }
    }

    /// Maximum `LabeledExpand` output length (`255 * Nh`) in bytes.
    pub const fn max_expand_len(self) -> usize {
        255 * self.n_h()
    }
}

/// RFC 9180 Section 4 `LabeledExtract(salt, label, ikm)`.
///
/// Computes `Extract(salt, "HPKE-v1" || suite_id || label || ikm)`.
pub(crate) fn labeled_extract(
    kdf: KdfId,
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Zeroizing<Vec<u8>> {
    let parts = [HPKE_VERSION_LABEL, suite_id, label, ikm];
    match kdf {
        KdfId::HkdfSha256 => {
            let prk = Zeroizing::new(hkdf::extract_multi(new256, &parts, salt));
            Zeroizing::new(prk.to_vec())
        }
        KdfId::HkdfSha384 => {
            let prk = Zeroizing::new(hkdf::extract_multi(new384, &parts, salt));
            Zeroizing::new(prk.to_vec())
        }
        KdfId::HkdfSha512 => {
            let prk = Zeroizing::new(hkdf::extract_multi(new512, &parts, salt));
            Zeroizing::new(prk.to_vec())
        }
    }
}

/// RFC 9180 Section 4 `LabeledExpand(prk, label, info, L)`.
///
/// Computes `Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)`.
pub(crate) fn labeled_expand(
    kdf: KdfId,
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    if len > kdf.max_expand_len() {
        return Err(CryptoError::InvalidLength);
    }
    let len_be = u16::try_from(len)
        .map_err(|_| CryptoError::InvalidLength)?
        .to_be_bytes();

    let mut out = Zeroizing::new(vec![0u8; len]);
    if len == 0 {
        return Ok(out);
    }

    let info_parts = [&len_be[..], HPKE_VERSION_LABEL, suite_id, label, info];
    match kdf {
        KdfId::HkdfSha256 => {
            Hkdf::from_prk(new256, prk).expand_multi_info(&info_parts, &mut out)?;
        }
        KdfId::HkdfSha384 => {
            Hkdf::from_prk(new384, prk).expand_multi_info(&info_parts, &mut out)?;
        }
        KdfId::HkdfSha512 => {
            Hkdf::from_prk(new512, prk).expand_multi_info(&info_parts, &mut out)?;
        }
    }

    Ok(out)
}
