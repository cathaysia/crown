use zeroize::Zeroize;

#[cfg(feature = "marshal")]
use super::Marshalable;
#[cfg(feature = "marshal")]
use crate::error::{CryptoError, CryptoResult};
use crate::{
    core::Update,
    hash::{Hash, HashUser},
    utils::{subtle::constant_time_eq, StackBuf},
};

const MAX_MARSHAL_SIZE: usize = 1024;
#[cfg(feature = "marshal")]
const HMAC_MARSHAL_MAGIC: &[u8; 4] = b"hmac";

/// HMAC structure implementing HMAC according to FIPS 198-1.
///
/// The HMAC algorithm works as follows:
/// - key is zero padded to the block size of the hash function
/// - ipad = 0x36 byte repeated for key length
/// - opad = 0x5c byte repeated for key length
/// - hmac = H([key ^ opad] H([key ^ ipad] text))
pub struct HMAC<const N: usize, H: Hash<N>> {
    /// Outer padding (key XOR 0x5c)
    opad: StackBuf<MAX_MARSHAL_SIZE>,
    /// Inner padding (key XOR 0x36)
    ipad: StackBuf<MAX_MARSHAL_SIZE>,
    /// Outer hash instance
    outer: H,
    /// Inner hash instance
    inner: H,
}

impl<const N: usize, H: Hash<N>> core::fmt::Debug for HMAC<N, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HMAC").finish_non_exhaustive()
    }
}

/// Compares two MAC slices in constant time without leaking their contents.
#[must_use]
pub fn equal(mac1: &[u8], mac2: &[u8]) -> bool {
    constant_time_eq(mac1, mac2)
}

impl<const N: usize, H: Hash<N>> HMAC<N, H> {
    fn zeroize_secrets(&mut self) {
        // StackBuf::zeroize clears the entire fixed-capacity backing array.
        self.opad.zeroize();
        self.ipad.zeroize();
        self.outer.reset();
        self.inner.reset();
        core::hint::black_box((&self.outer, &self.inner));
    }

    /// Create a new HMAC instance with the given hash function and key.
    pub fn new<F>(hash_fn: F, key: &[u8]) -> Self
    where
        F: Fn() -> H,
    {
        let mut outer = hash_fn();
        let mut inner = hash_fn();

        let block_size = inner.block_size();
        let mut ipad = StackBuf::<MAX_MARSHAL_SIZE>::zeroed(block_size);
        let mut opad = StackBuf::<MAX_MARSHAL_SIZE>::zeroed(block_size);

        // If key is longer than block size, hash it first; copy straight into
        // the pads to avoid an intermediate key buffer.
        if key.len() > block_size {
            outer.update(key);
            let mut hash = outer.sum();
            ipad[..hash.len()].copy_from_slice(&hash);
            opad[..hash.len()].copy_from_slice(&hash);
            hash.zeroize();
            outer.reset();
        } else {
            ipad[..key.len()].copy_from_slice(key);
            opad[..key.len()].copy_from_slice(key);
        }

        // XOR with ipad and opad constants
        for byte in ipad.as_mut_slice() {
            *byte ^= 0x36;
        }
        for byte in opad.as_mut_slice() {
            *byte ^= 0x5c;
        }

        // Initialize inner hash with ipad
        inner.update(&ipad);

        HMAC {
            opad,
            ipad,
            outer,
            inner,
        }
    }
}

impl<const N: usize, H: Hash<N>> Update for HMAC<N, H> {
    fn update(&mut self, buf: &[u8]) {
        self.inner.update(buf);
    }
}

impl<const N: usize, H: Hash<N>> HashUser for HMAC<N, H> {
    /// Reset the HMAC to its initial state.
    fn reset(&mut self) {
        self.inner.reset();
        self.inner.update(&self.ipad);
    }

    /// Get the output size of the HMAC (same as underlying hash).
    fn size(&self) -> usize {
        self.outer.size()
    }

    /// Get the block size of the underlying hash function.
    fn block_size(&self) -> usize {
        self.inner.block_size()
    }
}

impl<const N: usize, H: Hash<N>> Hash<N> for HMAC<N, H> {
    /// Compute the HMAC of the current state and return it.
    fn sum(&mut self) -> [u8; N] {
        self.outer.reset();
        self.outer.update(&self.opad);

        // Write the inner hash result to outer hash
        let mut inner_sum = self.inner.sum();
        self.outer.update(&inner_sum);
        inner_sum.zeroize();

        self.outer.sum()
    }
}

impl<const N: usize, H: Hash<N>> crate::mac::Mac<N> for HMAC<N, H> {
    fn finalize(self) -> [u8; N] {
        Hash::finalize(self)
    }
}

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl<const N: usize, H: Hash<N> + Marshalable> Marshalable for HMAC<N, H> {
    fn marshal_size(&self) -> usize {
        HMAC_MARSHAL_MAGIC.len() + 4 + self.ipad.len() + self.opad.len() + self.inner.marshal_size()
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let total = self.marshal_size();
        if out.len() < total {
            return Err(CryptoError::BufferTooSmall);
        }
        let bs = self.ipad.len();
        out[..4].copy_from_slice(HMAC_MARSHAL_MAGIC);
        out[4..8].copy_from_slice(&(bs as u32).to_be_bytes());
        out[8..8 + bs].copy_from_slice(&self.ipad);
        out[8 + bs..8 + 2 * bs].copy_from_slice(&self.opad);
        let written = self.inner.marshal_into(&mut out[8 + 2 * bs..])?;
        Ok(8 + 2 * bs + written)
    }

    fn unmarshal_binary(&mut self, data: &[u8]) -> CryptoResult<()> {
        if data.len() < 8 || &data[..4] != HMAC_MARSHAL_MAGIC {
            return Err(CryptoError::InvalidHashIdentifier);
        }
        let bs = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        if bs != self.block_size() || bs > MAX_MARSHAL_SIZE {
            return Err(CryptoError::InvalidHashState);
        }
        let header_len = 8 + 2 * bs;
        if data.len() != header_len + self.inner.marshal_size() {
            return Err(CryptoError::InvalidHashState);
        }
        self.inner.unmarshal_binary(&data[header_len..])?;
        self.ipad = StackBuf::<MAX_MARSHAL_SIZE>::zeroed(bs);
        self.ipad.as_mut_slice().copy_from_slice(&data[8..8 + bs]);
        self.opad = StackBuf::<MAX_MARSHAL_SIZE>::zeroed(bs);
        self.opad
            .as_mut_slice()
            .copy_from_slice(&data[8 + bs..header_len]);
        self.outer.reset();
        Ok(())
    }
}

impl<const N: usize, H: Hash<N>> Drop for HMAC<N, H> {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl<const N: usize, H: Hash<N> + Clone> Clone for HMAC<N, H> {
    fn clone(&self) -> Self {
        Self {
            opad: self.opad.clone(),
            ipad: self.ipad.clone(),
            outer: self.outer.clone(),
            inner: self.inner.clone(),
        }
    }
}

impl<const N: usize, H: Hash<N>> zeroize::ZeroizeOnDrop for HMAC<N, H> {}

/// Convenience function to create a new HMAC instance.
pub fn new<const N: usize, H, F>(hash_fn: F, key: &[u8]) -> HMAC<N, H>
where
    H: Hash<N>,
    F: Fn() -> H,
{
    HMAC::new(hash_fn, key)
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::hash::sha256::new256;

    #[test]
    fn sha256_reset_and_hmac_drop_scrub_block_buffer() {
        let key = [0xA5u8; 80];
        let mut hasher = new256();
        hasher.update(&key);
        assert!(
            !hasher.block_buffer_is_zero(),
            "partial block of a long key must land in the buffer"
        );
        hasher.reset();
        assert!(hasher.block_buffer_is_zero());

        let mut mac = HMAC::new(new256, &key);
        assert!(
            mac.outer.block_buffer_is_zero(),
            "hashing a key longer than the block must not leave key bytes in the outer buffer"
        );
        mac.update(b"payload-with-secret");
        assert!(!mac.inner.block_buffer_is_zero());
        // `Drop` calls `zeroize_secrets`, which resets both hash instances.
        mac.zeroize_secrets();
        assert!(mac.inner.block_buffer_is_zero());
        assert!(mac.outer.block_buffer_is_zero());
    }

    #[test]
    fn hmac_zeroize_clears_pads() {
        let empty_hash = new256().sum();

        let mut mac = HMAC::new(new256, b"top-secret-hmac-key");
        mac.update(b"secret payload");
        let _ = mac.sum();
        assert!(!mac.ipad.is_empty());
        assert!(!mac.opad.is_empty());
        assert!(mac.ipad.backing_bytes().iter().any(|&b| b != 0));
        assert!(mac.opad.backing_bytes().iter().any(|&b| b != 0));
        assert_ne!(mac.inner.sum(), empty_hash);
        assert_ne!(mac.outer.sum(), empty_hash);

        mac.zeroize_secrets();
        assert!(mac.ipad.is_empty());
        assert!(mac.opad.is_empty());
        assert!(mac.ipad.backing_bytes().iter().all(|&b| b == 0));
        assert!(mac.opad.backing_bytes().iter().all(|&b| b == 0));
        assert_eq!(mac.inner.sum(), empty_hash);
        assert_eq!(mac.outer.sum(), empty_hash);

        #[cfg(feature = "marshal")]
        {
            let mut mac_m = HMAC::new(new256, b"top-secret-hmac-key");
            mac_m.update(b"first-half");
            let mut state = [0u8; 512];
            let n = mac_m.marshal_into(&mut state).unwrap();

            let mut restored = HMAC::new(new256, b"different-key");
            restored.unmarshal_binary(&state[..n]).unwrap();
            mac_m.update(b"-second-half");
            restored.update(b"-second-half");
            assert_eq!(mac_m.sum(), restored.sum());

            mac_m.zeroize_secrets();
            assert!(mac_m.ipad.is_empty());
            assert!(mac_m.opad.is_empty());
            assert!(mac_m.ipad.backing_bytes().iter().all(|&b| b == 0));
            assert!(mac_m.opad.backing_bytes().iter().all(|&b| b == 0));
            assert_eq!(mac_m.inner.sum(), empty_hash);
            assert_eq!(mac_m.outer.sum(), empty_hash);
        }
    }

    /// Enabling the `marshal` feature must remain strictly additive: a custom
    /// `Hash<N>` type that does NOT implement `Marshalable` must work with `HMAC`.
    #[test]
    fn hmac_works_with_non_marshalable_hash_under_marshal_feature() {
        struct NonMarshalableHash {
            acc: [u8; 8],
        }
        impl NonMarshalableHash {
            fn new() -> Self {
                Self { acc: [0u8; 8] }
            }
        }
        impl Update for NonMarshalableHash {
            fn update(&mut self, buf: &[u8]) {
                for (i, &b) in buf.iter().enumerate() {
                    self.acc[i % 8] ^= b;
                }
            }
        }
        impl HashUser for NonMarshalableHash {
            fn reset(&mut self) {
                self.acc = [0u8; 8];
            }
            fn size(&self) -> usize {
                8
            }
            fn block_size(&self) -> usize {
                16
            }
        }
        impl Hash<8> for NonMarshalableHash {
            fn sum(&mut self) -> [u8; 8] {
                self.acc
            }
        }

        let mut mac = HMAC::new(NonMarshalableHash::new, b"key");
        mac.update(b"payload");
        let tag1 = mac.sum();
        mac.reset();
        mac.update(b"payload");
        let tag2 = mac.sum();
        assert_eq!(tag1, tag2);
    }

    #[test]
    fn hmac_implements_mac_trait() {
        use crate::error::CryptoError;
        use crate::mac::Mac;

        let mut expected_mac = HMAC::new(new256, b"mac-trait-key");
        expected_mac.update(b"hello hmac");
        let expected = expected_mac.sum();

        let mut m1 = HMAC::new(new256, b"mac-trait-key");
        m1.update(b"hello hmac");
        assert_eq!(Mac::finalize(m1), expected);

        let mut m2 = HMAC::new(new256, b"mac-trait-key");
        m2.update(b"hello hmac");
        assert_eq!(Mac::verify(m2, &expected), Ok(()));

        let mut bad = expected;
        bad[0] ^= 1;
        let mut m3 = HMAC::new(new256, b"mac-trait-key");
        m3.update(b"hello hmac");
        assert_eq!(
            Mac::verify(m3, &bad),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
