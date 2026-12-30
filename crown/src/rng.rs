//! Cryptographically secure random byte source traits, OS CSPRNG support, and
//! NIST SP 800-90A deterministic random bit generators (`drbg`).

#[cfg(any(feature = "getrandom", feature = "rand-core"))]
use crate::error::CryptoError;
use crate::error::CryptoResult;

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[path = "drbg/mod.rs"]
pub mod drbg;
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub use drbg::{HashDrbg, HmacDrbg};

/// Cryptographically secure random byte source used by key generation,
/// randomized signatures/encryption, padding, and PKI operations.
pub trait CryptoRng {
    /// Fill `out` with cryptographically secure random bytes.
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()>;
}

impl<R: CryptoRng + ?Sized> CryptoRng for &mut R {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        (**self).try_fill_bytes(out)
    }
}

/// Fill `out` with cryptographically secure bytes from the operating system CSPRNG.
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
pub fn fill_os_random(out: &mut [u8]) -> CryptoResult<()> {
    getrandom::fill(out).map_err(|_| CryptoError::RngError)
}

/// Stateless operating system CSPRNG backed by `getrandom`.
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRng;

#[cfg(feature = "getrandom")]
impl OsRng {
    /// Fill `out` with cryptographically secure bytes from the operating system CSPRNG.
    pub fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        fill_os_random(out)
    }
}

#[cfg(feature = "getrandom")]
impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        fill_os_random(out)
    }
}

#[cfg(all(feature = "getrandom", feature = "rand-core"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "getrandom", feature = "rand-core"))))]
impl rand_core::TryRngCore for OsRng {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        OsRng::try_fill_bytes(self, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        OsRng::try_fill_bytes(self, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        OsRng::try_fill_bytes(self, dst)
    }
}

#[cfg(all(feature = "getrandom", feature = "rand-core"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "getrandom", feature = "rand-core"))))]
impl rand_core::TryCryptoRng for OsRng {}

/// Adapter that bridges any [`rand_core::TryCryptoRng`] (including infallible
/// [`rand_core::CryptoRng`] generators) into [`CryptoRng`].
#[cfg(feature = "rand-core")]
#[cfg_attr(docsrs, doc(cfg(feature = "rand-core")))]
pub struct RandCoreAdapter<R>(pub R);

#[cfg(feature = "rand-core")]
impl<R> RandCoreAdapter<R> {
    /// Wrap a `rand_core` generator.
    pub fn new(inner: R) -> Self {
        Self(inner)
    }

    /// Consume the adapter and return the wrapped generator.
    pub fn into_inner(self) -> R {
        self.0
    }

    /// Borrow the wrapped generator.
    pub fn inner(&self) -> &R {
        &self.0
    }

    /// Mutably borrow the wrapped generator.
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.0
    }
}

#[cfg(feature = "rand-core")]
impl<R> core::fmt::Debug for RandCoreAdapter<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RandCoreAdapter").finish_non_exhaustive()
    }
}

#[cfg(feature = "rand-core")]
impl<R: rand_core::TryCryptoRng> CryptoRng for RandCoreAdapter<R> {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        rand_core::TryRngCore::try_fill_bytes(&mut self.0, out).map_err(|_| CryptoError::RngError)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "getrandom", feature = "rand-core"))]
    use super::*;

    #[cfg(feature = "getrandom")]
    fn assert_full_os_fill_overwrites(mut fill: impl FnMut(&mut [u8])) {
        const SENTINEL: u8 = 0xA5;
        let mut first = [SENTINEL; 65];
        let mut second = [SENTINEL; 65];
        fill(&mut first);
        fill(&mut second);

        // Verify both leading and trailing 32-byte windows were overwritten
        // (catches prefix-only / truncated fills; false-fail <= 2^-256).
        for (a_win, b_win) in [(&first[..32], &second[..32]), (&first[33..], &second[33..])] {
            assert_ne!(a_win, &[SENTINEL; 32]);
            assert_ne!(b_win, &[SENTINEL; 32]);
            assert_ne!(a_win, &[0u8; 32]);
            assert_ne!(b_win, &[0u8; 32]);
            assert_ne!(a_win, b_win);
        }
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn fill_os_random_produces_distinct_non_zero_outputs_and_handles_empty() {
        assert_eq!(fill_os_random(&mut []), Ok(()));
        assert_eq!(fill_os_random(&mut [0u8; 1]), Ok(()));

        assert_full_os_fill_overwrites(|buf| assert_eq!(fill_os_random(buf), Ok(())));
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn os_rng_try_fill_bytes_and_crypto_rng_trait_produce_distinct_non_zero_outputs() {
        let mut rng = OsRng;
        assert_eq!(rng.try_fill_bytes(&mut []), Ok(()));
        assert_eq!(CryptoRng::try_fill_bytes(&mut rng, &mut []), Ok(()));

        assert_full_os_fill_overwrites(|buf| assert_eq!(rng.try_fill_bytes(buf), Ok(())));
        assert_full_os_fill_overwrites(|buf| {
            assert_eq!(CryptoRng::try_fill_bytes(&mut rng, buf), Ok(()));
        });
    }

    #[cfg(feature = "rand-core")]
    #[derive(Debug)]
    struct SequenceCryptoRng {
        next: u8,
    }

    #[cfg(feature = "rand-core")]
    impl SequenceCryptoRng {
        fn new(start: u8) -> Self {
            Self { next: start }
        }
    }

    #[cfg(feature = "rand-core")]
    impl rand_core::RngCore for SequenceCryptoRng {
        fn next_u32(&mut self) -> u32 {
            let mut buf = [0u8; 4];
            self.fill_bytes(&mut buf);
            u32::from_le_bytes(buf)
        }

        fn next_u64(&mut self) -> u64 {
            let mut buf = [0u8; 8];
            self.fill_bytes(&mut buf);
            u64::from_le_bytes(buf)
        }

        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for byte in dst {
                *byte = self.next;
                self.next = self.next.wrapping_add(1);
            }
        }
    }

    #[cfg(feature = "rand-core")]
    impl rand_core::CryptoRng for SequenceCryptoRng {}

    #[cfg(feature = "rand-core")]
    struct FailingTryCryptoRng;

    #[cfg(feature = "rand-core")]
    impl rand_core::TryRngCore for FailingTryCryptoRng {
        type Error = CryptoError;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(CryptoError::RngError)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(CryptoError::RngError)
        }

        fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Self::Error> {
            Err(CryptoError::RngError)
        }
    }

    #[cfg(feature = "rand-core")]
    impl rand_core::TryCryptoRng for FailingTryCryptoRng {}

    #[cfg(feature = "rand-core")]
    #[derive(Debug)]
    struct ForeignRngError;

    #[cfg(feature = "rand-core")]
    impl core::fmt::Display for ForeignRngError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("foreign rng failure")
        }
    }

    #[cfg(feature = "rand-core")]
    impl core::error::Error for ForeignRngError {}

    #[cfg(feature = "rand-core")]
    struct ForeignFailingTryCryptoRng;

    #[cfg(feature = "rand-core")]
    impl rand_core::TryRngCore for ForeignFailingTryCryptoRng {
        type Error = ForeignRngError;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(ForeignRngError)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(ForeignRngError)
        }

        fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Self::Error> {
            Err(ForeignRngError)
        }
    }

    #[cfg(feature = "rand-core")]
    impl rand_core::TryCryptoRng for ForeignFailingTryCryptoRng {}

    #[cfg(feature = "rand-core")]
    #[test]
    fn rand_core_adapter_passthrough_error_and_accessors() {
        fn fill_via_generic_crypto_rng<R: CryptoRng>(
            mut rng: R,
            dst: &mut [u8],
        ) -> CryptoResult<()> {
            rng.try_fill_bytes(dst)
        }

        let mut adapter = RandCoreAdapter::new(SequenceCryptoRng::new(0x10));

        assert_eq!(CryptoRng::try_fill_bytes(&mut adapter, &mut []), Ok(()));
        assert_eq!(adapter.inner().next, 0x10);

        let mut first = [0u8; 5];
        assert_eq!(CryptoRng::try_fill_bytes(&mut adapter, &mut first), Ok(()));
        assert_eq!(first, [0x10, 0x11, 0x12, 0x13, 0x14]);
        assert_eq!(adapter.inner().next, 0x15);

        adapter.inner_mut().next = 0xA0;
        let mut second = [0u8; 3];
        assert_eq!(CryptoRng::try_fill_bytes(&mut adapter, &mut second), Ok(()));
        assert_eq!(second, [0xA0, 0xA1, 0xA2]);

        // Exercise blanket `impl<R: CryptoRng + ?Sized> CryptoRng for &mut R`
        // for both sized `&mut RandCoreAdapter<_>` and unsized `&mut dyn CryptoRng`.
        let mut via_mut_ref = [0u8; 2];
        assert_eq!(
            fill_via_generic_crypto_rng(&mut adapter, &mut via_mut_ref),
            Ok(())
        );
        assert_eq!(via_mut_ref, [0xA3, 0xA4]);

        let mut via_dyn_ref = [0u8; 2];
        let dyn_rng: &mut dyn CryptoRng = &mut adapter;
        assert_eq!(
            fill_via_generic_crypto_rng(dyn_rng, &mut via_dyn_ref),
            Ok(())
        );
        assert_eq!(via_dyn_ref, [0xA5, 0xA6]);

        let inner = adapter.into_inner();
        assert_eq!(inner.next, 0xA7);

        let mut failing = RandCoreAdapter::new(FailingTryCryptoRng);
        let mut buf = [0xCCu8; 4];
        assert_eq!(
            CryptoRng::try_fill_bytes(&mut failing, &mut buf),
            Err(CryptoError::RngError)
        );
        assert_eq!(buf, [0xCCu8; 4]);

        let mut foreign_failing = RandCoreAdapter::new(ForeignFailingTryCryptoRng);
        let mut foreign_buf = [0xCCu8; 4];
        assert_eq!(
            CryptoRng::try_fill_bytes(&mut foreign_failing, &mut foreign_buf),
            Err(CryptoError::RngError)
        );
        assert_eq!(foreign_buf, [0xCCu8; 4]);

        // Exercise blanket `&mut R` impl with failing adapters (sized and ?Sized).
        let mut failing_mut_buf = [0xCCu8; 4];
        assert_eq!(
            fill_via_generic_crypto_rng(&mut foreign_failing, &mut failing_mut_buf),
            Err(CryptoError::RngError)
        );
        assert_eq!(failing_mut_buf, [0xCCu8; 4]);

        let mut failing_dyn_buf = [0xCCu8; 4];
        let dyn_failing: &mut dyn CryptoRng = &mut foreign_failing;
        assert_eq!(
            fill_via_generic_crypto_rng(dyn_failing, &mut failing_dyn_buf),
            Err(CryptoError::RngError)
        );
        assert_eq!(failing_dyn_buf, [0xCCu8; 4]);
    }

    #[cfg(feature = "rand-core")]
    #[test]
    fn rand_core_adapter_debug_is_redacted() {
        let adapter = RandCoreAdapter::new(SequenceCryptoRng::new(0x5A));
        assert_eq!(alloc::format!("{adapter:?}"), "RandCoreAdapter { .. }");
        assert_eq!(alloc::format!("{adapter:#?}"), "RandCoreAdapter { .. }");

        struct OpaqueRng(#[allow(dead_code)] u8);
        let opaque = RandCoreAdapter::new(OpaqueRng(0x5A));
        assert_eq!(alloc::format!("{opaque:?}"), "RandCoreAdapter { .. }");
        assert_eq!(alloc::format!("{opaque:#?}"), "RandCoreAdapter { .. }");
    }

    #[cfg(all(feature = "getrandom", feature = "rand-core"))]
    #[test]
    fn os_rng_try_rng_core_and_unwrap_err() {
        fn fill_via_try_crypto_rng<R: rand_core::TryCryptoRng>(
            rng: &mut R,
            dst: &mut [u8],
        ) -> Result<(), R::Error> {
            rng.try_fill_bytes(dst)
        }

        fn fill_via_crypto_rng<R: rand_core::CryptoRng>(rng: &mut R, dst: &mut [u8]) {
            rng.fill_bytes(dst);
        }

        let mut rng = OsRng;
        assert_eq!(fill_via_try_crypto_rng(&mut rng, &mut []), Ok(()));
        assert_full_os_fill_overwrites(|buf| {
            assert_eq!(fill_via_try_crypto_rng(&mut rng, buf), Ok(()));
        });

        let mut words32_a = [0u32; 4];
        let mut words32_b = [0u32; 4];
        for word in words32_a.iter_mut().chain(&mut words32_b) {
            *word = rand_core::TryRngCore::try_next_u32(&mut rng).unwrap();
        }
        assert_ne!(words32_a, [0u32; 4]);
        assert_ne!(words32_b, [0u32; 4]);
        assert_ne!(words32_a, words32_b);

        let mut or32 = words32_a
            .into_iter()
            .chain(words32_b)
            .fold(0u32, |acc, w| acc | w);
        for _ in 0..8 {
            or32 |= rand_core::TryRngCore::try_next_u32(&mut rng).unwrap();
        }
        assert!(
            or32.to_le_bytes().iter().all(|&b| b != 0),
            "expected all 4 bytes of try_next_u32 to be populated: {or32:#010x}"
        );

        let mut words64_a = [0u64; 2];
        let mut words64_b = [0u64; 2];
        for word in words64_a.iter_mut().chain(&mut words64_b) {
            *word = rand_core::TryRngCore::try_next_u64(&mut rng).unwrap();
        }
        assert_ne!(words64_a, [0u64; 2]);
        assert_ne!(words64_b, [0u64; 2]);
        assert_ne!(words64_a, words64_b);

        let mut or64 = words64_a
            .into_iter()
            .chain(words64_b)
            .fold(0u64, |acc, w| acc | w);
        for _ in 0..12 {
            or64 |= rand_core::TryRngCore::try_next_u64(&mut rng).unwrap();
        }
        assert!(
            or64.to_le_bytes().iter().all(|&b| b != 0),
            "expected all 8 bytes of try_next_u64 to be populated: {or64:#018x}"
        );

        let mut infallible = rand_core::TryRngCore::unwrap_err(OsRng);
        assert_full_os_fill_overwrites(|buf| fill_via_crypto_rng(&mut infallible, buf));

        let mut unwrapped_u32_a = [0u32; 4];
        let mut unwrapped_u32_b = [0u32; 4];
        for word in unwrapped_u32_a.iter_mut().chain(&mut unwrapped_u32_b) {
            *word = rand_core::RngCore::next_u32(&mut infallible);
        }
        assert_ne!(unwrapped_u32_a, [0u32; 4]);
        assert_ne!(unwrapped_u32_a, unwrapped_u32_b);

        let mut unwrapped_u64_a = [0u64; 2];
        let mut unwrapped_u64_b = [0u64; 2];
        for word in unwrapped_u64_a.iter_mut().chain(&mut unwrapped_u64_b) {
            *word = rand_core::RngCore::next_u64(&mut infallible);
        }
        assert_ne!(unwrapped_u64_a, [0u64; 2]);
        assert_ne!(unwrapped_u64_a, unwrapped_u64_b);

        let mut adapted_fallible = RandCoreAdapter::new(OsRng);
        assert_full_os_fill_overwrites(|buf| {
            assert_eq!(
                CryptoRng::try_fill_bytes(&mut adapted_fallible, buf),
                Ok(())
            );
        });

        let mut adapted = RandCoreAdapter::new(rand_core::TryRngCore::unwrap_err(OsRng));
        assert_full_os_fill_overwrites(|buf| {
            assert_eq!(CryptoRng::try_fill_bytes(&mut adapted, buf), Ok(()));
        });
    }
}
