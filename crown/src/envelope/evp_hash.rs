use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::{DynHash, Hash, HashUser};
use crate::mac::hmac::HMAC;
use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::Zeroize;

/// Canonical digest algorithm tag carried by [`EvpHash`] so callers (such as
/// RSA PKCS#1 v1.5 `DigestInfo` selection) identify digests by value rather
/// than comparing function pointer addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum EvpHashId {
    Sha1,
    Sha224,
    Sha256,
    Sha2_256_192,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
    Keccak224,
    Keccak256,
    Keccak384,
    Keccak512,
    KeccakKmac128,
    KeccakKmac256,
    Sm3,
    Ripemd160,
    #[cfg(feature = "legacy")]
    Md2,
    #[cfg(feature = "legacy")]
    Md4,
    #[cfg(feature = "legacy")]
    Md5,
    #[cfg(feature = "legacy")]
    Md5Sha1,
    #[cfg(feature = "legacy")]
    Mdc2,
    #[cfg(feature = "legacy")]
    Whirlpool,
}

macro_rules! impl_internal_hash_methods {
    (
        [$(($new_fn:ident, $hmac_fn:ident, $alg_id:expr, $hash_fn:expr)),* $(,)?]
    ) => {
        $(
            #[allow(dead_code)]
            pub(crate) fn $new_fn() -> CryptoResult<Self> {
                Ok(Self::new_impl($hash_fn(), Some($alg_id)))
            }

            #[allow(dead_code)]
            pub(crate) fn $hmac_fn(key: &[u8]) -> CryptoResult<Self> {
                Ok(Self::new_impl(HMAC::new($hash_fn, key), None))
            }
        )*
    };
}

macro_rules! impl_hash_methods {
    (
        normal: [$(($new_fn:ident, $hmac_fn:ident, $alg_id:expr, $hash_fn:expr)),* $(,)?],
        variant: [$(($var_new_fn:ident, $variant_fn:expr)),* $(,)?] $(,)?
    ) => {
        $(
            /// Create a new digest state for this hash algorithm.
            pub fn $new_fn() -> CryptoResult<Self> {
                Ok(Self::new_impl($hash_fn(), Some($alg_id)))
            }

            /// Create a new keyed HMAC state using this hash algorithm.
            pub fn $hmac_fn(key: &[u8]) -> CryptoResult<Self> {
                Ok(Self::new_impl(HMAC::new($hash_fn, key), None))
            }
        )*
        $(
            /// Create a new variable-length keyed or unkeyed BLAKE2 state.
            pub fn $var_new_fn(key: Option<&[u8]>, key_len: usize) -> CryptoResult<Self> {
                Ok(Self::new_impl_variant($variant_fn(key, key_len)?))
            }
        )*
    };
}

/// Type-erased cryptographic hash (and HMAC) supporting runtime algorithm selection.
pub struct EvpHash {
    inner: Box<dyn DynHash + Send + Sync>,
    #[cfg_attr(not(feature = "asymmetric"), allow(dead_code))]
    alg: Option<EvpHashId>,
}

impl core::fmt::Debug for EvpHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvpHash")
            .field("size", &self.size())
            .finish_non_exhaustive()
    }
}

impl EvpHash {
    #[cfg_attr(not(feature = "asymmetric"), allow(dead_code))]
    pub(crate) const fn algorithm_id(&self) -> Option<EvpHashId> {
        self.alg
    }

    fn new_impl<T, const N: usize>(h: T, alg: Option<EvpHashId>) -> Self
    where
        T: Hash<N> + Send + Sync + 'static,
    {
        struct Wrapper<T, const N: usize>(T);

        impl<T, const N: usize> Update for Wrapper<T, N>
        where
            T: Hash<N>,
        {
            fn update(&mut self, buf: &[u8]) {
                self.0.update(buf);
            }
        }

        impl<T, const N: usize> HashUser for Wrapper<T, N>
        where
            T: Hash<N>,
        {
            fn reset(&mut self) {
                self.0.reset();
            }

            fn size(&self) -> usize {
                self.0.size()
            }

            fn block_size(&self) -> usize {
                self.0.block_size()
            }
        }

        impl<T, const N: usize> DynHash for Wrapper<T, N>
        where
            T: Hash<N>,
        {
            fn finalize_into(&mut self, out: &mut [u8]) -> CryptoResult<usize> {
                if out.len() < N {
                    return Err(CryptoError::BufferTooSmall);
                }
                let digest = self.0.sum();
                out[..N].copy_from_slice(&digest);
                Ok(N)
            }

            fn finalize_vec(&mut self) -> Vec<u8> {
                self.0.sum().to_vec()
            }
        }

        Self {
            inner: Box::new(Wrapper(h)),
            alg,
        }
    }

    fn new_impl_variant<T>(h: T) -> Self
    where
        T: DynHash + Send + Sync + 'static,
    {
        Self {
            inner: Box::new(h),
            alg: None,
        }
    }

    impl_hash_methods!(
        normal: [
            (new_sha224, new_sha224_hmac, EvpHashId::Sha224, crate::hash::sha256::new224),
            (new_sha256, new_sha256_hmac, EvpHashId::Sha256, crate::hash::sha256::new256),
            (new_sha2_256_192, new_sha2_256_192_hmac, EvpHashId::Sha2_256_192, crate::hash::sha256::new256_192),
            (new_sha384, new_sha384_hmac, EvpHashId::Sha384, crate::hash::sha512::new384),
            (new_sha512, new_sha512_hmac, EvpHashId::Sha512, crate::hash::sha512::new512),
            (new_sha512_224, new_sha512_224_hmac, EvpHashId::Sha512_224, crate::hash::sha512::new512_224),
            (new_sha512_256, new_sha512_256_hmac, EvpHashId::Sha512_256, crate::hash::sha512::new512_256),
            (new_sha3_224, new_sha3_224_hmac, EvpHashId::Sha3_224, crate::hash::sha3::new224),
            (new_sha3_256, new_sha3_256_hmac, EvpHashId::Sha3_256, crate::hash::sha3::new256),
            (new_sha3_384, new_sha3_384_hmac, EvpHashId::Sha3_384, crate::hash::sha3::new384),
            (new_sha3_512, new_sha3_512_hmac, EvpHashId::Sha3_512, crate::hash::sha3::new512),
            (new_shake128, new_shake128_hmac, EvpHashId::Shake128, crate::hash::sha3::new_shake128),
            (new_shake256, new_shake256_hmac, EvpHashId::Shake256, crate::hash::sha3::new_shake256),
            (new_keccak224, new_keccak224_hmac, EvpHashId::Keccak224, crate::hash::sha3::new_legacy_keccak224),
            (new_keccak256, new_keccak256_hmac, EvpHashId::Keccak256, crate::hash::sha3::new_legacy_keccak256),
            (new_keccak384, new_keccak384_hmac, EvpHashId::Keccak384, crate::hash::sha3::new_legacy_keccak384),
            (new_keccak512, new_keccak512_hmac, EvpHashId::Keccak512, crate::hash::sha3::new_legacy_keccak512),
            (new_keccak_kmac_128, new_keccak_kmac_128_hmac, EvpHashId::KeccakKmac128, crate::hash::sha3::new_keccak_kmac128),
            (new_keccak_kmac_256, new_keccak_kmac_256_hmac, EvpHashId::KeccakKmac256, crate::hash::sha3::new_keccak_kmac256),
            (new_sm3, new_sm3_hmac, EvpHashId::Sm3, crate::hash::sm3::new_sm3),
        ],
        variant: [
            (new_blake2s, crate::hash::blake2s::Blake2sVariable::new),
            (new_blake2b, crate::hash::blake2b::Blake2bVariable::new),
        ],
    );

    impl_internal_hash_methods!([
        (
            new_sha1_internal,
            new_sha1_hmac_internal,
            EvpHashId::Sha1,
            crate::hash::sha1::new
        ),
        (
            new_ripemd160_internal,
            new_ripemd160_hmac_internal,
            EvpHashId::Ripemd160,
            crate::hash::ripemd160::new_ripemd160
        ),
    ]);

    /// Compute the digest without destroying the absorbed state.
    #[must_use]
    pub fn sum(&mut self) -> Vec<u8> {
        self.inner.finalize_vec()
    }

    /// Compare `expected` to the current digest in constant time.
    ///
    /// Use this instead of `self.sum() == expected` so HMAC verification does
    /// not leak through a variable-time comparison.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] when the tags differ.
    pub fn verify_hmac(&mut self, expected: &[u8]) -> CryptoResult<()> {
        let mut got = self.sum();
        let ok = crate::utils::subtle::constant_time_eq(&got, expected);
        got.zeroize();
        if ok {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

#[cfg(feature = "legacy")]
impl EvpHash {
    impl_internal_hash_methods!([
        (
            new_md2_internal,
            new_md2_hmac_internal,
            EvpHashId::Md2,
            crate::hash::md2::new_md2
        ),
        (
            new_md4_internal,
            new_md4_hmac_internal,
            EvpHashId::Md4,
            crate::hash::md4::new_md4
        ),
        (
            new_md5_internal,
            new_md5_hmac_internal,
            EvpHashId::Md5,
            crate::hash::md5::new_md5
        ),
        (
            new_md5_sha1_internal,
            new_md5_sha1_hmac_internal,
            EvpHashId::Md5Sha1,
            crate::hash::md5_sha1::new_md5_sha1
        ),
        (
            new_mdc2_internal,
            new_mdc2_hmac_internal,
            EvpHashId::Mdc2,
            crate::hash::mdc2::new_mdc2
        ),
        (
            new_whirlpool_internal,
            new_whirlpool_hmac_internal,
            EvpHashId::Whirlpool,
            crate::hash::whirlpool::new_whirlpool
        ),
    ]);
}

impl Update for EvpHash {
    fn update(&mut self, buf: &[u8]) {
        self.inner.update(buf);
    }
}

impl HashUser for EvpHash {
    fn reset(&mut self) {
        self.inner.reset();
    }

    fn size(&self) -> usize {
        self.inner.size()
    }

    fn block_size(&self) -> usize {
        self.inner.block_size()
    }
}

impl DynHash for EvpHash {
    fn finalize_into(&mut self, out: &mut [u8]) -> CryptoResult<usize> {
        self.inner.finalize_into(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smoke test for the OpenSSL-parity digest factories added on
    /// 2026-10-03: `abc` digest bytes come from the vendored OpenSSL 3.5.8 CLI.
    #[test]
    fn test_openssl_parity_digest_factories() {
        type Factory = fn() -> CryptoResult<EvpHash>;

        let cases: [(&str, Factory, &str); 7] = [
            (
                "keccak224",
                EvpHash::new_keccak224,
                "c30411768506ebe1c2871b1ee2e87d38df342317300a9b97a95ec6a8",
            ),
            (
                "keccak256",
                EvpHash::new_keccak256,
                "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            ),
            (
                "keccak384",
                EvpHash::new_keccak384,
                "f7df1165f033337be098e7d288ad6a2f74409d7a60b49c36642218de161b1f99\
                 f8c681e4afaf31a34db29fb763e3c28e",
            ),
            (
                "keccak512",
                EvpHash::new_keccak512,
                "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5\
                 d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96",
            ),
            (
                "sha2_256_192",
                EvpHash::new_sha2_256_192,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9c",
            ),
            (
                "keccak_kmac_128",
                EvpHash::new_keccak_kmac_128,
                "3bcfe6e0471a2168f61c444843e32aea0a09ec15bd9155f169189147f98c11fc",
            ),
            (
                "keccak_kmac_256",
                EvpHash::new_keccak_kmac_256,
                "f4e4a2d747910716f38c8ec58a5a50f6b0ea4ebd1e4c92a19e9b36ae640580f1\
                 fda41b8b534dfc57a1a719528dadc28e3e6181daba9dc9595e459e249b2bcd95",
            ),
        ];

        for (name, new, expected) in cases {
            let mut h = new().unwrap();
            h.update(b"abc");
            assert_eq!(hex::encode(h.sum()), expected, "{name}");
        }
    }

    #[test]
    fn test_dyn_hash_finalize_into_and_vec() {
        use digest::{Update as _, VariableOutput};

        // FIPS 180-4 SHA-256("abc")
        const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let mut h = EvpHash::new_sha256().unwrap();
        h.update(b"abc");

        let mut too_small = [0xAAu8; 31];
        assert_eq!(
            h.finalize_into(&mut too_small),
            Err(CryptoError::BufferTooSmall)
        );
        assert_eq!(too_small, [0xAAu8; 31]);

        let mut large_sha = [0xffu8; 40];
        assert_eq!(h.finalize_into(&mut large_sha).unwrap(), 32);
        assert_eq!(hex::encode(&large_sha[..32]), SHA256_ABC);
        assert_eq!(&large_sha[32..], &[0xffu8; 8]);
        assert_eq!(hex::encode(h.finalize_vec()), SHA256_ABC);
        assert_eq!(hex::encode(h.sum()), SHA256_ABC);

        // finalize_into must preserve the running state.
        h.update(b"def");
        assert_eq!(
            h.finalize_vec().as_slice(),
            crate::hash::sha256::sum256(b"abcdef").as_slice()
        );

        // Variable-length BLAKE2b-20 via DynHash verified against RustCrypto blake2.
        let mut ref_b2 = blake2::Blake2bVar::new(20).unwrap();
        ref_b2.update(b"abc");
        let mut expected_b2 = [0u8; 20];
        ref_b2.finalize_variable(&mut expected_b2).unwrap();

        let mut b2 = EvpHash::new_blake2b(None, 20).unwrap();
        b2.update(b"abc");
        let mut small_b2 = [0xAAu8; 19];
        assert_eq!(
            b2.finalize_into(&mut small_b2),
            Err(CryptoError::BufferTooSmall)
        );
        assert_eq!(small_b2, [0xAAu8; 19]);

        let mut large_b2 = [0xffu8; 32];
        assert_eq!(b2.finalize_into(&mut large_b2).unwrap(), 20);
        assert_eq!(&large_b2[..20], &expected_b2);
        assert_eq!(&large_b2[20..], &[0xffu8; 12]);
        assert_eq!(b2.finalize_vec().as_slice(), &expected_b2);

        // Variable-length BLAKE2s-20 via DynHash verified against RustCrypto blake2.
        let mut ref_b2s = blake2::Blake2sVar::new(20).unwrap();
        ref_b2s.update(b"abc");
        let mut expected_b2s = [0u8; 20];
        ref_b2s.finalize_variable(&mut expected_b2s).unwrap();

        let mut b2s = EvpHash::new_blake2s(None, 20).unwrap();
        b2s.update(b"abc");
        let mut large_b2s = [0xffu8; 32];
        assert_eq!(b2s.finalize_into(&mut large_b2s).unwrap(), 20);
        assert_eq!(&large_b2s[..20], &expected_b2s);
        assert_eq!(&large_b2s[20..], &[0xffu8; 12]);
        assert_eq!(b2s.finalize_vec().as_slice(), &expected_b2s);
    }
}
