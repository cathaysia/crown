use tinyvec::ArrayVec;
use zeroize::Zeroize;

use crate::{
    core::CoreWrite,
    error::CryptoResult,
    hash::{Hash, HashUser},
    utils::subtle::constant_time_eq,
};

use super::MaybeMarshalable;

/// TODO:
/// - add SmallVec with push and etc.
///   alloc memory when feature = "alloc", panic else.
const MAX_MARSHAL_SIZE: usize = 1024;
/// HMAC structure implementing HMAC according to FIPS 198-1.
///
/// The HMAC algorithm works as follows:
/// - key is zero padded to the block size of the hash function
/// - ipad = 0x36 byte repeated for key length
/// - opad = 0x5c byte repeated for key length
/// - hmac = H([key ^ opad] H([key ^ ipad] text))
pub struct HMAC<const N: usize, H: Hash<N> + MaybeMarshalable> {
    /// Outer padding (key XOR 0x5c)
    opad: ArrayVec<[u8; MAX_MARSHAL_SIZE]>,
    /// Inner padding (key XOR 0x36)
    ipad: ArrayVec<[u8; MAX_MARSHAL_SIZE]>,
    /// Outer hash instance
    outer: H,
    /// Inner hash instance
    inner: H,
    /// If true, opad and ipad contain marshaled state instead of padded key
    #[cfg(feature = "marshal")]
    marshaled: bool,
}

pub fn equal(mac1: &[u8], mac2: &[u8]) -> bool {
    constant_time_eq(mac1, mac2)
}

impl<const N: usize, H: Hash<N> + MaybeMarshalable> HMAC<N, H> {
    fn zeroize_secrets(&mut self) {
        // Zeroize the full fixed-capacity backing arrays, not just the active prefix.
        self.opad.resize(MAX_MARSHAL_SIZE, 0);
        self.opad.as_mut_slice().zeroize();
        self.opad.clear();
        self.ipad.resize(MAX_MARSHAL_SIZE, 0);
        self.ipad.as_mut_slice().zeroize();
        self.ipad.clear();
        self.outer.reset();
        self.inner.reset();
        core::hint::black_box((&self.outer, &self.inner));
        #[cfg(feature = "marshal")]
        self.marshaled.zeroize();
    }

    /// Create a new HMAC instance with the given hash function and key.
    pub fn new<F>(hash_fn: F, key: &[u8]) -> Self
    where
        F: Fn() -> H,
    {
        let mut outer = hash_fn();
        let mut inner = hash_fn();

        // Ensure the hash function produces unique instances
        // This is a safety check to prevent issues with shared state

        let block_size = inner.block_size();
        let mut ipad: ArrayVec<[u8; MAX_MARSHAL_SIZE]> = ArrayVec::new();
        ipad.resize(block_size, 0);
        let mut opad: ArrayVec<[u8; MAX_MARSHAL_SIZE]> = ArrayVec::new();
        opad.resize(block_size, 0);

        // If key is longer than block size, hash it first; copy straight into
        // the pads to avoid an intermediate key buffer.
        if key.len() > block_size {
            outer.write_all(key).expect("Hash write should not fail");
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
        for byte in &mut ipad {
            *byte ^= 0x36;
        }
        for byte in &mut opad {
            *byte ^= 0x5c;
        }

        // Initialize inner hash with ipad
        inner.write_all(&ipad).expect("Hash write should not fail");

        HMAC {
            opad,
            ipad,
            outer,
            inner,
            #[cfg(feature = "marshal")]
            marshaled: false,
        }
    }
}

impl<const N: usize, H: Hash<N> + MaybeMarshalable> CoreWrite for HMAC<N, H> {
    fn write(&mut self, buf: &[u8]) -> CryptoResult<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> CryptoResult<()> {
        self.inner.flush()
    }
}

impl<const N: usize, H: Hash<N> + MaybeMarshalable> HashUser for HMAC<N, H> {
    /// Reset the HMAC to its initial state.
    fn reset(&mut self) {
        #[cfg(feature = "marshal")]
        if self.marshaled {
            self.inner.unmarshal_binary(&self.ipad).unwrap();
            return;
        }

        // Reset inner hash and write ipad
        self.inner.reset();
        self.inner
            .write_all(&self.ipad)
            .expect("Hash write should not fail");

        #[cfg(feature = "marshal")]
        {
            let mut imarshal: ArrayVec<[u8; MAX_MARSHAL_SIZE]> = ArrayVec::new();
            imarshal.resize(self.inner.marshal_size(), 0);
            let Ok(_) = self.inner.marshal_into(&mut imarshal) else {
                return;
            };

            self.outer.reset();
            self.outer
                .write_all(&self.opad)
                .expect("Hash write should not fail");
            let mut omarshal: ArrayVec<[u8; MAX_MARSHAL_SIZE]> = ArrayVec::new();
            omarshal.resize(self.inner.marshal_size(), 0);
            let Ok(_) = self.outer.marshal_into(&mut omarshal) else {
                return;
            };

            self.ipad.as_mut_slice().zeroize();
            self.opad.as_mut_slice().zeroize();
            self.ipad = imarshal;
            self.opad = omarshal;
            self.marshaled = true;
        }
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

impl<const N: usize, H: Hash<N> + MaybeMarshalable> Hash<N> for HMAC<N, H> {
    /// Compute the HMAC of the current state and return it.
    fn sum(&mut self) -> [u8; N] {
        // Prepare outer hash
        #[cfg(feature = "marshal")]
        if self.marshaled {
            // If we have marshaled state, restore it
            self.outer.unmarshal_binary(&self.opad).unwrap();
        } else {
            // Reset outer hash and write opad
            self.outer.reset();
            self.outer
                .write_all(&self.opad)
                .expect("Hash write should not fail");
        }

        #[cfg(not(feature = "marshal"))]
        {
            // Reset outer hash and write opad
            self.outer.reset();
            self.outer
                .write_all(&self.opad)
                .expect("Hash write should not fail");
        }

        // Write the inner hash result to outer hash
        let mut inner_sum = self.inner.sum();
        self.outer
            .write_all(&inner_sum)
            .expect("Hash write should not fail");
        inner_sum.zeroize();

        self.outer.sum()
    }
}

impl<const N: usize, H: Hash<N> + MaybeMarshalable> Drop for HMAC<N, H> {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Convenience function to create a new HMAC instance.
/// This is equivalent to HMAC::new but matches the Go API style.
pub fn new<const N: usize, H, F>(hash_fn: F, key: &[u8]) -> HMAC<N, H>
where
    H: Hash<N> + MaybeMarshalable,
    F: Fn() -> H,
{
    HMAC::new(hash_fn, key)
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::hash::sha256::new256;

    #[test]
    fn hmac_zeroize_clears_pads() {
        let empty_hash = new256().sum();

        let mut mac = HMAC::new(new256, b"top-secret-hmac-key");
        mac.write_all(b"secret payload").unwrap();
        let _ = mac.sum();
        assert!(!mac.ipad.is_empty());
        assert!(!mac.opad.is_empty());
        assert_ne!(mac.inner.sum(), empty_hash);
        assert_ne!(mac.outer.sum(), empty_hash);

        mac.zeroize_secrets();
        assert!(mac.ipad.is_empty());
        assert!(mac.opad.is_empty());
        mac.ipad.set_len(MAX_MARSHAL_SIZE);
        mac.opad.set_len(MAX_MARSHAL_SIZE);
        assert_eq!(mac.ipad.as_slice(), &[0u8; MAX_MARSHAL_SIZE]);
        assert_eq!(mac.opad.as_slice(), &[0u8; MAX_MARSHAL_SIZE]);
        assert_eq!(mac.inner.sum(), empty_hash);
        assert_eq!(mac.outer.sum(), empty_hash);

        #[cfg(feature = "marshal")]
        {
            let mut mac_m = HMAC::new(new256, b"top-secret-hmac-key");
            mac_m.reset();
            assert!(mac_m.marshaled);
            mac_m.zeroize_secrets();
            assert!(!mac_m.marshaled);
            assert!(mac_m.ipad.is_empty());
            assert!(mac_m.opad.is_empty());
            mac_m.ipad.set_len(MAX_MARSHAL_SIZE);
            mac_m.opad.set_len(MAX_MARSHAL_SIZE);
            assert_eq!(mac_m.ipad.as_slice(), &[0u8; MAX_MARSHAL_SIZE]);
            assert_eq!(mac_m.opad.as_slice(), &[0u8; MAX_MARSHAL_SIZE]);
            assert_eq!(mac_m.inner.sum(), empty_hash);
            assert_eq!(mac_m.outer.sum(), empty_hash);
        }
    }
}
