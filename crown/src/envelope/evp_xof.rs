//! Type-erased extendable-output functions (XOFs).

use crate::core::{ExtendableOutput, Update, XofReader};
use crate::error::CryptoResult;
use crate::hash::sha3;
use crate::mac::kmac::{Kmac128, Kmac256};
use alloc::boxed::Box;

trait EvpXofInner: Update + Send + Sync {
    fn finalize_boxed(self: Box<Self>) -> EvpXofReader;
}

impl<T> EvpXofInner for T
where
    T: ExtendableOutput + Send + Sync + 'static,
    T::Reader: Send + Sync + 'static,
{
    fn finalize_boxed(self: Box<Self>) -> EvpXofReader {
        EvpXofReader(Box::new((*self).finalize_xof()))
    }
}

/// Type-erased XOF in its absorbing phase.
pub struct EvpXof(Box<dyn EvpXofInner>);

impl core::fmt::Debug for EvpXof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvpXof").finish_non_exhaustive()
    }
}

/// Type-erased XOF squeezing reader produced by [`EvpXof::finalize_xof`].
pub struct EvpXofReader(Box<dyn XofReader + Send + Sync>);

impl core::fmt::Debug for EvpXofReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvpXofReader").finish_non_exhaustive()
    }
}

impl EvpXof {
    fn new_impl<T>(xof: T) -> Self
    where
        T: ExtendableOutput + Send + Sync + 'static,
        T::Reader: Send + Sync + 'static,
    {
        Self(Box::new(xof))
    }

    /// SHAKE128 (FIPS 202).
    pub fn new_shake128() -> Self {
        Self::new_impl(sha3::new_shake128())
    }

    /// SHAKE256 (FIPS 202).
    pub fn new_shake256() -> Self {
        Self::new_impl(sha3::new_shake256())
    }

    /// cSHAKE128 (NIST SP 800-185).
    pub fn new_cshake128(n: &[u8], s: &[u8]) -> Self {
        Self::new_impl(sha3::new_cshake128(n, s))
    }

    /// cSHAKE256 (NIST SP 800-185).
    pub fn new_cshake256(n: &[u8], s: &[u8]) -> Self {
        Self::new_impl(sha3::new_cshake256(n, s))
    }

    /// Plain Keccak-KMAC-128 XOF (OpenSSL `KECCAK-KMAC-128`).
    pub fn new_keccak_kmac_128() -> Self {
        Self::new_impl(sha3::new_keccak_kmac128())
    }

    /// Plain Keccak-KMAC-256 XOF (OpenSSL `KECCAK-KMAC-256`).
    pub fn new_keccak_kmac_256() -> Self {
        Self::new_impl(sha3::new_keccak_kmac256())
    }

    /// KMAC128-XOF (NIST SP 800-185).
    pub fn new_kmac128(key: &[u8], custom: &[u8]) -> CryptoResult<Self> {
        Ok(Self::new_impl(Kmac128::new(key, custom)?))
    }

    /// KMAC256-XOF (NIST SP 800-185).
    pub fn new_kmac256(key: &[u8], custom: &[u8]) -> CryptoResult<Self> {
        Ok(Self::new_impl(Kmac256::new(key, custom)?))
    }
}

impl Update for EvpXof {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

impl ExtendableOutput for EvpXof {
    type Reader = EvpXofReader;

    fn finalize_xof(self) -> EvpXofReader {
        self.0.finalize_boxed()
    }
}

impl XofReader for EvpXofReader {
    fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shake_and_cshake_match_direct_implementations() {
        let msg = b"the quick brown fox jumps over the lazy dog";

        // SHAKE128 streaming update + streaming squeeze vs direct one-shot.
        let mut evp = EvpXof::new_shake128();
        evp.update(&msg[..10]);
        evp.update(&msg[10..]);
        let mut reader = evp.finalize_xof();
        let mut got = [0u8; 77];
        reader.squeeze(&mut got[..13]);
        reader.squeeze(&mut got[13..50]);
        reader.squeeze(&mut got[50..]);

        let mut direct = sha3::new_shake128();
        direct.update(msg);
        let expected: [u8; 77] = direct.finalize_xof().squeeze_array();
        assert_eq!(got, expected);

        // SHAKE256
        let mut evp256 = EvpXof::new_shake256();
        evp256.update(msg);
        let got256: [u8; 96] = evp256.finalize_xof().squeeze_array();
        let mut direct256 = sha3::new_shake256();
        direct256.update(msg);
        let expected256: [u8; 96] = direct256.finalize_xof().squeeze_array();
        assert_eq!(got256, expected256);

        // cSHAKE128 / cSHAKE256
        let mut evp_c128 = EvpXof::new_cshake128(b"fn", b"custom");
        evp_c128.update(msg);
        let got_c128: [u8; 64] = evp_c128.finalize_xof().squeeze_array();
        let mut direct_c128 = sha3::new_cshake128(b"fn", b"custom");
        direct_c128.update(msg);
        assert_eq!(got_c128, direct_c128.finalize_xof().squeeze_array::<64>());

        let mut evp_c256 = EvpXof::new_cshake256(b"fn", b"custom");
        evp_c256.update(msg);
        let got_c256: [u8; 64] = evp_c256.finalize_xof().squeeze_array();
        let mut direct_c256 = sha3::new_cshake256(b"fn", b"custom");
        direct_c256.update(msg);
        assert_eq!(got_c256, direct_c256.finalize_xof().squeeze_array::<64>());
    }

    #[test]
    fn kmac_and_keccak_kmac_xof_match_direct() {
        let key = b"super-secret-kmac-key";
        let custom = b"evp-xof-test";
        let msg = b"payload bytes";

        let mut evp128 = EvpXof::new_kmac128(key, custom).unwrap();
        evp128.update(msg);
        let got128: [u8; 64] = evp128.finalize_xof().squeeze_array();
        let mut direct128 = Kmac128::new(key, custom).unwrap();
        direct128.update(msg);
        let mut expected128 = [0u8; 64];
        direct128.finalize_xof().squeeze(&mut expected128);
        assert_eq!(got128, expected128);

        let mut evp256 = EvpXof::new_kmac256(key, custom).unwrap();
        evp256.update(msg);
        let got256: [u8; 80] = evp256.finalize_xof().squeeze_array();
        let mut direct256 = Kmac256::new(key, custom).unwrap();
        direct256.update(msg);
        let mut expected256 = [0u8; 80];
        direct256.finalize_xof().squeeze(&mut expected256);
        assert_eq!(got256, expected256);

        let mut evp_kk128 = EvpXof::new_keccak_kmac_128();
        evp_kk128.update(msg);
        let got_kk128: [u8; 48] = evp_kk128.finalize_xof().squeeze_array();
        let mut direct_kk128 = sha3::new_keccak_kmac128();
        direct_kk128.update(msg);
        assert_eq!(got_kk128, direct_kk128.finalize_xof().squeeze_array::<48>());

        let mut evp_kk256 = EvpXof::new_keccak_kmac_256();
        evp_kk256.update(msg);
        let got_kk256: [u8; 48] = evp_kk256.finalize_xof().squeeze_array();
        let mut direct_kk256 = sha3::new_keccak_kmac256();
        direct_kk256.update(msg);
        assert_eq!(got_kk256, direct_kk256.finalize_xof().squeeze_array::<48>());
    }

    #[test]
    fn evp_xof_multi_rate_streaming_empty_and_cshake_fallback() {
        use digest::{ExtendableOutput as _, Update as _, XofReader as _};

        // Multi-rate message (> 2 * 168 bytes) and multi-rate output (> 2 * 168 bytes).
        let msg: alloc::vec::Vec<u8> = (0..400usize).map(|i| (i * 37 + 13) as u8).collect();
        let mut expected128 = [0u8; 400];
        let mut ref128 = ::sha3::Shake128::default();
        ref128.update(&msg);
        ref128.finalize_xof().read(&mut expected128);

        let mut evp128 = EvpXof::new_shake128();
        for chunk in msg.chunks(53) {
            evp128.update(chunk);
        }
        let mut reader = evp128.finalize_xof();
        let mut got128 = [0u8; 400];
        // Mix zero-length, partial-block, exact-rate (168), and cross-rate squeezes.
        let splits = [0, 1, 13, 168, 0, 199, 19];
        let mut pos = 0;
        for len in splits {
            reader.squeeze(&mut got128[pos..pos + len]);
            pos += len;
        }
        assert_eq!(pos, got128.len());
        assert_eq!(got128, expected128);

        // SP 800-185 §3.3: cSHAKE with empty N and S equals SHAKE.
        let mut c128 = EvpXof::new_cshake128(b"", b"");
        c128.update(&msg);
        let mut got_c128 = [0u8; 400];
        c128.finalize_xof().squeeze(&mut got_c128);
        assert_eq!(got_c128, expected128);

        // FIPS 202 SHAKE256("") 32-byte KAT.
        let mut empty_evp = EvpXof::new_shake256();
        empty_evp.update(b"");
        let empty_out: [u8; 32] = empty_evp.finalize_xof().squeeze_array();
        assert_eq!(
            hex::encode(empty_out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );

        let mut expected256 = [0u8; 350];
        let mut ref256 = ::sha3::Shake256::default();
        ref256.update(&msg);
        ref256.finalize_xof().read(&mut expected256);

        let mut evp256 = EvpXof::new_shake256();
        evp256.update(&msg);
        let mut r256 = evp256.finalize_xof();
        let mut got256 = [0u8; 350];
        r256.squeeze(&mut got256[..136]);
        r256.squeeze(&mut []);
        r256.squeeze(&mut got256[136..273]);
        r256.squeeze(&mut got256[273..]);
        assert_eq!(got256, expected256);

        let mut c256 = EvpXof::new_cshake256(b"", b"");
        c256.update(&msg);
        let mut got_c256 = [0u8; 350];
        c256.finalize_xof().squeeze(&mut got_c256);
        assert_eq!(got_c256, expected256);
    }
}
