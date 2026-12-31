//! NIST SP 800-90A DRBGs: HMAC-DRBG and Hash-DRBG (SHA-256).

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha256::{new256, sum256};
use crate::hash::Hash;
use crate::mac::hmac::HMAC;

use alloc::vec;
use alloc::vec::Vec;
use zeroize::Zeroize;
const SHA256_LEN: usize = 32;
/// Minimum entropy length in bytes for 256-bit security strength (NIST SP 800-90A Table 2).
const MIN_ENTROPY_LEN: usize = 32;
/// Maximum bytes permitted in a single SP 800-90A generate request (2^19 bits = 65536 bytes).
pub const MAX_BYTES_PER_REQUEST: usize = 65_536;
/// SP 800-90A seedlen for SHA-256 Hash_DRBG = 440 bits.
const HASH_SEED_LEN: usize = 55;
const RESEED_INTERVAL: u64 = 1 << 48;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_LEN] {
    let mut mac = HMAC::new(new256, key);
    mac.update(data);
    mac.finalize()
}

/// HMAC_DRBG_Update (SP 800-90A §10.1.2.2)
fn hmac_drbg_update(provided: &[u8], k: &mut [u8], v: &mut [u8]) {
    // K = HMAC(K, V || 0x00 || provided_data)
    let mut buf = Vec::with_capacity(v.len() + 1 + provided.len());
    buf.extend_from_slice(v);
    buf.push(0x00);
    buf.extend_from_slice(provided);
    let mut nk = hmac_sha256(k, &buf);
    buf.zeroize();
    k.copy_from_slice(&nk);
    nk.zeroize();
    // V = HMAC(K, V)
    let mut nv = hmac_sha256(k, v);
    v.copy_from_slice(&nv);
    nv.zeroize();

    if !provided.is_empty() {
        let mut buf = Vec::with_capacity(v.len() + 1 + provided.len());
        buf.extend_from_slice(v);
        buf.push(0x01);
        buf.extend_from_slice(provided);
        let mut nk = hmac_sha256(k, &buf);
        buf.zeroize();
        k.copy_from_slice(&nk);
        nk.zeroize();
        let mut nv = hmac_sha256(k, v);
        v.copy_from_slice(&nv);
        nv.zeroize();
    }
}

/// HMAC_DRBG (SP 800-90A §10.1.2), SHA-256.
pub struct HmacDrbg {
    k: [u8; SHA256_LEN],
    v: [u8; SHA256_LEN],
    reseed_counter: u64,
    #[cfg(all(feature = "std", unix))]
    pid: u32,
}

impl HmacDrbg {
    fn zeroize_state(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
        self.reseed_counter.zeroize();
        #[cfg(all(feature = "std", unix))]
        self.pid.zeroize();
    }

    /// Instantiate with `entropy || nonce || personalization` as seed material.
    ///
    /// This constructor accepts arbitrary entropy lengths for deterministic
    /// testing and KAT vectors. For production callers supplying manual entropy,
    /// prefer [`Self::try_new`] (which enforces at least 32 bytes of entropy) or
    /// [`Self::from_os_entropy`].
    pub fn new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut seed = Vec::with_capacity(entropy.len() + nonce.len() + personalization.len());
        seed.extend_from_slice(entropy);
        seed.extend_from_slice(nonce);
        seed.extend_from_slice(personalization);

        let mut k = [0u8; SHA256_LEN];
        let mut v = [0x01u8; SHA256_LEN];
        hmac_drbg_update(&seed, &mut k, &mut v);
        seed.zeroize();
        HmacDrbg {
            k,
            v,
            reseed_counter: 1,
            #[cfg(all(feature = "std", unix))]
            pid: std::process::id(),
        }
    }

    /// Instantiate with `entropy || nonce || personalization`, rejecting
    /// entropy shorter than 32 bytes (256-bit security strength per SP 800-90A).
    pub fn try_new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> CryptoResult<Self> {
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        Ok(Self::new(entropy, nonce, personalization))
    }

    /// Instantiate from OS CSPRNG entropy (32-byte entropy and 16-byte nonce).
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn from_os_entropy(personalization: &[u8]) -> CryptoResult<Self> {
        let mut seed = zeroize::Zeroizing::new([0u8; 48]);
        crate::rng::fill_os_random(&mut seed[..])?;
        Ok(Self::new(&seed[..32], &seed[32..], personalization))
    }

    /// Reseed with `entropy || additional` as seed material.
    ///
    /// For production callers enforcing the SP 800-90A 32-byte entropy floor,
    /// prefer [`Self::try_reseed`] or [`Self::reseed_from_os`].
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        let mut seed = Vec::with_capacity(entropy.len() + additional.len());
        seed.extend_from_slice(entropy);
        seed.extend_from_slice(additional);
        hmac_drbg_update(&seed, &mut self.k, &mut self.v);
        seed.zeroize();
        self.reseed_counter = 1;
        #[cfg(all(feature = "std", unix))]
        {
            self.pid = std::process::id();
        }
    }

    /// Reseed with `entropy || additional`, rejecting entropy shorter than
    /// 32 bytes (256-bit security strength per SP 800-90A).
    pub fn try_reseed(&mut self, entropy: &[u8], additional: &[u8]) -> CryptoResult<()> {
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        self.reseed(entropy, additional);
        Ok(())
    }

    /// Reseed with 32 bytes of fresh entropy from the OS CSPRNG.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn reseed_from_os(&mut self, additional: &[u8]) -> CryptoResult<()> {
        let mut entropy = zeroize::Zeroizing::new([0u8; 32]);
        crate::rng::fill_os_random(&mut entropy[..])?;
        self.reseed(&entropy[..], additional);
        Ok(())
    }

    /// Generate `out.len()` bytes (at most [`MAX_BYTES_PER_REQUEST`] = 65536).
    /// `additional` may be empty.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> CryptoResult<()> {
        if out.len() > MAX_BYTES_PER_REQUEST {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        if self.reseed_counter > RESEED_INTERVAL {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue,
            ));
        }
        #[cfg(all(feature = "std", unix))]
        {
            let cur_pid = std::process::id();
            if cur_pid != self.pid {
                #[cfg(feature = "getrandom")]
                {
                    self.reseed_from_os(&[])?;
                    self.pid = cur_pid;
                }
                #[cfg(not(feature = "getrandom"))]
                {
                    return Err(CryptoError::RngError);
                }
            }
        }
        if !additional.is_empty() {
            hmac_drbg_update(additional, &mut self.k, &mut self.v);
        }

        let mut offset = 0;
        while offset < out.len() {
            let mut nv = hmac_sha256(&self.k, &self.v);
            self.v.copy_from_slice(&nv);
            nv.zeroize();
            let n = core::cmp::min(SHA256_LEN, out.len() - offset);
            out[offset..offset + n].copy_from_slice(&self.v[..n]);
            offset += n;
        }

        // Update with additional (or empty) after generation
        hmac_drbg_update(additional, &mut self.k, &mut self.v);
        self.reseed_counter += 1;
        Ok(())
    }
}

impl core::fmt::Debug for HmacDrbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HmacDrbg").finish_non_exhaustive()
    }
}

impl crate::rng::CryptoRng for HmacDrbg {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        self.generate(out, &[])
    }
}

#[cfg(feature = "rand-core")]
#[cfg_attr(docsrs, doc(cfg(feature = "rand-core")))]
impl rand_core::TryRngCore for HmacDrbg {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.generate(&mut buf, &[])?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.generate(&mut buf, &[])?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.generate(dst, &[])
    }
}

#[cfg(feature = "rand-core")]
#[cfg_attr(docsrs, doc(cfg(feature = "rand-core")))]
impl rand_core::TryCryptoRng for HmacDrbg {}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl zeroize::ZeroizeOnDrop for HmacDrbg {}

/// Hash_df (SP 800-90A §10.3.1)
fn hash_df(input: &[u8], out: &mut [u8]) {
    let blocks = out.len().div_ceil(SHA256_LEN);
    let mut temp = vec![0u8; blocks.saturating_mul(SHA256_LEN)];
    let mut counter: u8 = 1;
    let bits = (out.len() as u32) * 8;
    let mut offset = 0;
    while offset < out.len() {
        let mut buf = Vec::with_capacity(1 + 4 + input.len());
        buf.push(counter);
        buf.extend_from_slice(&bits.to_be_bytes());
        buf.extend_from_slice(input);
        let mut h = sum256(&buf);
        buf.zeroize();
        temp[offset..offset + SHA256_LEN].copy_from_slice(&h);
        h.zeroize();
        offset += SHA256_LEN;
        counter = counter.wrapping_add(1);
    }
    out.copy_from_slice(&temp[..out.len()]);
    temp[out.len()..].zeroize();
    temp.truncate(out.len());
    temp.zeroize();
}

/// Hashgen (SP 800-90A §10.3.3), SHA-256.
fn hashgen(requested: usize, v: &[u8; HASH_SEED_LEN]) -> Vec<u8> {
    let blocks = requested.div_ceil(SHA256_LEN);
    let mut temp = vec![0u8; blocks.saturating_mul(SHA256_LEN)];
    let mut data = *v;
    let mut offset = 0;
    while offset < requested {
        let mut h = sum256(&data);
        temp[offset..offset + SHA256_LEN].copy_from_slice(&h);
        h.zeroize();
        // data = (data + 1) mod 2^seedlen
        for i in (0..HASH_SEED_LEN).rev() {
            data[i] = data[i].wrapping_add(1);
            if data[i] != 0 {
                break;
            }
        }
        offset += SHA256_LEN;
    }
    data.zeroize();
    temp[requested..].zeroize();
    temp.truncate(requested);
    temp
}

/// Add two big-endian byte slices modulo 2^(8*n) into `acc`.
fn add_assign(acc: &mut [u8], other: &[u8]) {
    let n = acc.len();
    debug_assert_eq!(other.len(), n);
    let mut carry = 0u16;
    for i in (0..n).rev() {
        let s = acc[i] as u16 + other[i] as u16 + carry;
        acc[i] = s as u8;
        carry = s >> 8;
    }
}

/// Hash_DRBG (SP 800-90A §10.1.1), SHA-256, seedlen = 440 bits.
pub struct HashDrbg {
    v: [u8; HASH_SEED_LEN],
    c: [u8; HASH_SEED_LEN],
    reseed_counter: u64,
    #[cfg(all(feature = "std", unix))]
    pid: u32,
}

impl HashDrbg {
    fn zeroize_state(&mut self) {
        self.v.zeroize();
        self.c.zeroize();
        self.reseed_counter.zeroize();
        #[cfg(all(feature = "std", unix))]
        self.pid.zeroize();
    }

    /// Instantiate with `entropy || nonce || personalization` as seed material.
    ///
    /// This constructor accepts arbitrary entropy lengths for deterministic
    /// testing and KAT vectors. For production callers supplying manual entropy,
    /// prefer [`Self::try_new`] (which enforces at least 32 bytes of entropy) or
    /// [`Self::from_os_entropy`].
    pub fn new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut seed = Vec::with_capacity(entropy.len() + nonce.len() + personalization.len());
        seed.extend_from_slice(entropy);
        seed.extend_from_slice(nonce);
        seed.extend_from_slice(personalization);

        let mut v = [0u8; HASH_SEED_LEN];
        hash_df(&seed, &mut v);
        seed.zeroize();

        // C = Hash_df(0x00 || V)
        let mut c_in = Vec::with_capacity(1 + HASH_SEED_LEN);
        c_in.push(0x00);
        c_in.extend_from_slice(&v);
        let mut c = [0u8; HASH_SEED_LEN];
        hash_df(&c_in, &mut c);
        c_in.zeroize();
        HashDrbg {
            v,
            c,
            reseed_counter: 1,
            #[cfg(all(feature = "std", unix))]
            pid: std::process::id(),
        }
    }

    /// Instantiate with `entropy || nonce || personalization`, rejecting
    /// entropy shorter than 32 bytes (256-bit security strength per SP 800-90A).
    pub fn try_new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> CryptoResult<Self> {
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        Ok(Self::new(entropy, nonce, personalization))
    }

    /// Instantiate from OS CSPRNG entropy (32-byte entropy and 16-byte nonce).
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn from_os_entropy(personalization: &[u8]) -> CryptoResult<Self> {
        let mut seed = zeroize::Zeroizing::new([0u8; 48]);
        crate::rng::fill_os_random(&mut seed[..])?;
        Ok(Self::new(&seed[..32], &seed[32..], personalization))
    }

    /// Reseed with `entropy || additional` as seed material.
    ///
    /// For production callers enforcing the SP 800-90A 32-byte entropy floor,
    /// prefer [`Self::try_reseed`] or [`Self::reseed_from_os`].
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        let mut seed = Vec::with_capacity(entropy.len() + additional.len());
        seed.extend_from_slice(entropy);
        seed.extend_from_slice(additional);

        let mut v_in = Vec::with_capacity(1 + HASH_SEED_LEN + seed.len());
        v_in.push(0x01);
        v_in.extend_from_slice(&self.v);
        v_in.extend_from_slice(&seed);
        seed.zeroize();
        hash_df(&v_in, &mut self.v);
        v_in.zeroize();

        let mut c_in = Vec::with_capacity(1 + HASH_SEED_LEN);
        c_in.push(0x00);
        c_in.extend_from_slice(&self.v);
        hash_df(&c_in, &mut self.c);
        c_in.zeroize();
        self.reseed_counter = 1;
        #[cfg(all(feature = "std", unix))]
        {
            self.pid = std::process::id();
        }
    }

    /// Reseed with `entropy || additional`, rejecting entropy shorter than
    /// 32 bytes (256-bit security strength per SP 800-90A).
    pub fn try_reseed(&mut self, entropy: &[u8], additional: &[u8]) -> CryptoResult<()> {
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        self.reseed(entropy, additional);
        Ok(())
    }

    /// Reseed with 32 bytes of fresh entropy from the OS CSPRNG.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn reseed_from_os(&mut self, additional: &[u8]) -> CryptoResult<()> {
        let mut entropy = zeroize::Zeroizing::new([0u8; 32]);
        crate::rng::fill_os_random(&mut entropy[..])?;
        self.reseed(&entropy[..], additional);
        Ok(())
    }

    /// Generate `out.len()` bytes (at most [`MAX_BYTES_PER_REQUEST`] = 65536).
    /// `additional` may be empty.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> CryptoResult<()> {
        if out.len() > MAX_BYTES_PER_REQUEST {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        if self.reseed_counter > RESEED_INTERVAL {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue,
            ));
        }
        #[cfg(all(feature = "std", unix))]
        {
            let cur_pid = std::process::id();
            if cur_pid != self.pid {
                #[cfg(feature = "getrandom")]
                {
                    self.reseed_from_os(&[])?;
                    self.pid = cur_pid;
                }
                #[cfg(not(feature = "getrandom"))]
                {
                    return Err(CryptoError::RngError);
                }
            }
        }
        // SP 800-90A §10.1.1.4 step 2:
        // w = Hash(0x02 || V || additional_input); V = (V + w) mod 2^seedlen.
        if !additional.is_empty() {
            let mut w_in = Vec::with_capacity(1 + HASH_SEED_LEN + additional.len());
            w_in.push(0x02);
            w_in.extend_from_slice(&self.v);
            w_in.extend_from_slice(additional);
            let mut w = sum256(&w_in);
            w_in.zeroize();

            let mut w_seeded = [0u8; HASH_SEED_LEN];
            w_seeded[HASH_SEED_LEN - SHA256_LEN..].copy_from_slice(&w);
            w.zeroize();
            add_assign(&mut self.v, &w_seeded);
            w_seeded.zeroize();
        }

        let mut temp = hashgen(out.len(), &self.v);
        out.copy_from_slice(&temp);
        temp.zeroize();

        // H = Hash(0x03 || V)
        let mut h_in = Vec::with_capacity(1 + HASH_SEED_LEN);
        h_in.push(0x03);
        h_in.extend_from_slice(&self.v);
        let mut h = sum256(&h_in);
        h_in.zeroize();

        // V = (V + H + C + reseed_counter) mod 2^seedlen
        let mut h_seeded = [0u8; HASH_SEED_LEN];
        h_seeded[HASH_SEED_LEN - 32..].copy_from_slice(&h);
        h.zeroize();
        add_assign(&mut self.v, &h_seeded);
        h_seeded.zeroize();
        add_assign(&mut self.v, &self.c);
        let mut ctr = [0u8; HASH_SEED_LEN];
        let bc = self.reseed_counter.to_be_bytes();
        ctr[HASH_SEED_LEN - 8..].copy_from_slice(&bc);
        add_assign(&mut self.v, &ctr);
        ctr.zeroize();

        self.reseed_counter += 1;
        Ok(())
    }
}

impl core::fmt::Debug for HashDrbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HashDrbg").finish_non_exhaustive()
    }
}

impl crate::rng::CryptoRng for HashDrbg {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        self.generate(out, &[])
    }
}

#[cfg(feature = "rand-core")]
#[cfg_attr(docsrs, doc(cfg(feature = "rand-core")))]
impl rand_core::TryRngCore for HashDrbg {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.generate(&mut buf, &[])?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.generate(&mut buf, &[])?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.generate(dst, &[])
    }
}

#[cfg(feature = "rand-core")]
#[cfg_attr(docsrs, doc(cfg(feature = "rand-core")))]
impl rand_core::TryCryptoRng for HashDrbg {}

impl Drop for HashDrbg {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl zeroize::ZeroizeOnDrop for HashDrbg {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_drbg_determinism() {
        let e = [0x01u8; 32];
        let n = [0x02u8; 16];
        let mut a = HmacDrbg::new(&e, &n, b"test");
        let mut b = HmacDrbg::new(&e, &n, b"test");
        let mut oa = [0u8; 64];
        let mut ob = [0u8; 64];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_eq!(oa, ob);

        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_eq!(oa, ob);
    }

    #[test]
    fn hmac_drbg_reseed_changes_output() {
        let e = [0x01u8; 32];
        let n = [0x02u8; 16];
        let mut a = HmacDrbg::new(&e, &n, b"");
        let mut b = HmacDrbg::new(&e, &n, b"");
        b.reseed(&[0xAAu8; 32], b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn hmac_drbg_additional_changes_output() {
        let e = [0x01u8; 32];
        let n = [0x02u8; 16];
        let mut a = HmacDrbg::new(&e, &n, b"");
        let mut b = HmacDrbg::new(&e, &n, b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"extra").unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn hmac_drbg_distinct_entropy() {
        let mut a = HmacDrbg::new(&[1u8; 32], &[2u8; 16], b"");
        let mut b = HmacDrbg::new(&[9u8; 32], &[8u8; 16], b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn hash_drbg_determinism() {
        let e = [0x03u8; 32];
        let n = [0x04u8; 16];
        let mut a = HashDrbg::new(&e, &n, b"p");
        let mut b = HashDrbg::new(&e, &n, b"p");
        let mut oa = [0u8; 40];
        let mut ob = [0u8; 40];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_eq!(oa, ob);
    }

    #[test]
    fn hash_drbg_reseed_changes_output() {
        let e = [0x03u8; 32];
        let n = [0x04u8; 16];
        let mut a = HashDrbg::new(&e, &n, b"");
        let mut b = HashDrbg::new(&e, &n, b"");
        b.reseed(&[0x55u8; 32], b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn hash_drbg_distinct_streams() {
        let mut a = HashDrbg::new(&[1u8; 32], &[2u8; 16], b"");
        let mut b = HashDrbg::new(&[9u8; 32], &[8u8; 16], b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn hash_drbg_additional_changes_output() {
        let e = [0x03u8; 32];
        let n = [0x04u8; 16];
        let mut a = HashDrbg::new(&e, &n, b"");
        let mut b = HashDrbg::new(&e, &n, b"");
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"add").unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn hmac_drbg_zeroizes_state() {
        let mut drbg = HmacDrbg::new(&[0x42u8; 32], &[0x24u8; 16], b"pers");
        let mut out = [0u8; 32];
        drbg.generate(&mut out, b"add").unwrap();
        assert_ne!(drbg.k, [0u8; SHA256_LEN]);
        assert_ne!(drbg.v, [0u8; SHA256_LEN]);
        assert_ne!(drbg.reseed_counter, 0);

        drbg.zeroize_state();
        assert_eq!(drbg.k, [0u8; SHA256_LEN]);
        assert_eq!(drbg.v, [0u8; SHA256_LEN]);
        assert_eq!(drbg.reseed_counter, 0);
    }

    #[test]
    fn hash_drbg_zeroizes_state() {
        let mut drbg = HashDrbg::new(&[0x42u8; 32], &[0x24u8; 16], b"pers");
        let mut out = [0u8; 32];
        drbg.generate(&mut out, b"add").unwrap();
        assert_ne!(drbg.v, [0u8; HASH_SEED_LEN]);
        assert_ne!(drbg.c, [0u8; HASH_SEED_LEN]);
        assert_ne!(drbg.reseed_counter, 0);

        drbg.zeroize_state();
        assert_eq!(drbg.v, [0u8; HASH_SEED_LEN]);
        assert_eq!(drbg.c, [0u8; HASH_SEED_LEN]);
        assert_eq!(drbg.reseed_counter, 0);
    }

    #[test]
    fn hmac_drbg_debug_is_redacted() {
        let drbg = HmacDrbg::new(&[0x42u8; 32], &[0x24u8; 16], b"pers");
        assert_eq!(alloc::format!("{drbg:?}"), "HmacDrbg { .. }");
        assert_eq!(alloc::format!("{drbg:#?}"), "HmacDrbg { .. }");
    }

    #[test]
    fn hash_drbg_debug_is_redacted() {
        let drbg = HashDrbg::new(&[0x42u8; 32], &[0x24u8; 16], b"pers");
        assert_eq!(alloc::format!("{drbg:?}"), "HashDrbg { .. }");
        assert_eq!(alloc::format!("{drbg:#?}"), "HashDrbg { .. }");
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn hmac_drbg_from_os_entropy_and_reseed_from_os() {
        let mut a = HmacDrbg::from_os_entropy(b"pers").unwrap();
        let mut b = HmacDrbg::from_os_entropy(b"pers").unwrap();
        let mut c = HmacDrbg::from_os_entropy(b"").unwrap();
        assert_eq!(a.reseed_counter, 1);
        assert_eq!(b.reseed_counter, 1);
        assert_eq!(c.reseed_counter, 1);

        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        let mut oc = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        c.generate(&mut oc, b"").unwrap();
        assert_ne!(oa, [0u8; 32]);
        assert_ne!(ob, [0u8; 32]);
        assert_ne!(oc, [0u8; 32]);
        assert_ne!(oa, ob);
        assert_ne!(oa, oc);

        // Start from identically seeded DRBGs so reseed_from_os must visibly
        // mix fresh, non-zero, non-constant OS entropy into the state.
        let seed_e = [0x12u8; 32];
        let seed_n = [0x34u8; 16];
        let mut r_os1 = HmacDrbg::new(&seed_e, &seed_n, b"pers");
        let mut r_os2 = HmacDrbg::new(&seed_e, &seed_n, b"pers");
        let mut r_zero = HmacDrbg::new(&seed_e, &seed_n, b"pers");
        let mut r_unreseeded = HmacDrbg::new(&seed_e, &seed_n, b"pers");

        r_os1.reseed_counter = RESEED_INTERVAL + 1;
        let mut err_buf = [0xAAu8; 32];
        assert_eq!(
            r_os1.generate(&mut err_buf, b""),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(err_buf, [0xAAu8; 32]);

        r_os1.reseed_from_os(b"extra").unwrap();
        r_os2.reseed_from_os(b"extra").unwrap();
        assert_eq!(r_os1.reseed_counter, 1);
        assert_eq!(r_os2.reseed_counter, 1);
        r_zero.reseed(&[0u8; 32], b"extra");

        let mut o_os1 = [0u8; 32];
        let mut o_os2 = [0u8; 32];
        let mut o_zero = [0u8; 32];
        let mut o_unreseeded = [0u8; 32];
        r_os1.generate(&mut o_os1, b"").unwrap();
        r_os2.generate(&mut o_os2, b"").unwrap();
        r_zero.generate(&mut o_zero, b"").unwrap();
        r_unreseeded.generate(&mut o_unreseeded, b"").unwrap();

        assert_ne!(o_os1, [0u8; 32]);
        assert_ne!(o_os2, [0u8; 32]);
        assert_ne!(o_os1, o_os2);
        assert_ne!(o_os1, o_zero);
        assert_ne!(o_os2, o_zero);
        assert_ne!(o_os1, o_unreseeded);
        assert_ne!(o_os2, o_unreseeded);

        r_os1.reseed_from_os(b"").unwrap();
        assert_eq!(r_os1.reseed_counter, 1);
        let mut o_empty_add = [0u8; 32];
        r_os1.generate(&mut o_empty_add, b"").unwrap();
        assert_ne!(o_empty_add, [0u8; 32]);
        assert_ne!(o_empty_add, o_os1);
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn hash_drbg_from_os_entropy_and_reseed_from_os() {
        let mut a = HashDrbg::from_os_entropy(b"pers").unwrap();
        let mut b = HashDrbg::from_os_entropy(b"pers").unwrap();
        let mut c = HashDrbg::from_os_entropy(b"").unwrap();
        assert_eq!(a.reseed_counter, 1);
        assert_eq!(b.reseed_counter, 1);
        assert_eq!(c.reseed_counter, 1);

        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        let mut oc = [0u8; 32];
        a.generate(&mut oa, b"").unwrap();
        b.generate(&mut ob, b"").unwrap();
        c.generate(&mut oc, b"").unwrap();
        assert_ne!(oa, [0u8; 32]);
        assert_ne!(ob, [0u8; 32]);
        assert_ne!(oc, [0u8; 32]);
        assert_ne!(oa, ob);
        assert_ne!(oa, oc);

        let seed_e = [0x56u8; 32];
        let seed_n = [0x78u8; 16];
        let mut r_os1 = HashDrbg::new(&seed_e, &seed_n, b"pers");
        let mut r_os2 = HashDrbg::new(&seed_e, &seed_n, b"pers");
        let mut r_zero = HashDrbg::new(&seed_e, &seed_n, b"pers");
        let mut r_unreseeded = HashDrbg::new(&seed_e, &seed_n, b"pers");

        r_os1.reseed_counter = RESEED_INTERVAL + 1;
        let mut err_buf = [0x55u8; 32];
        assert_eq!(
            r_os1.generate(&mut err_buf, b""),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(err_buf, [0x55u8; 32]);

        r_os1.reseed_from_os(b"extra").unwrap();
        r_os2.reseed_from_os(b"extra").unwrap();
        assert_eq!(r_os1.reseed_counter, 1);
        assert_eq!(r_os2.reseed_counter, 1);
        r_zero.reseed(&[0u8; 32], b"extra");

        let mut o_os1 = [0u8; 32];
        let mut o_os2 = [0u8; 32];
        let mut o_zero = [0u8; 32];
        let mut o_unreseeded = [0u8; 32];
        r_os1.generate(&mut o_os1, b"").unwrap();
        r_os2.generate(&mut o_os2, b"").unwrap();
        r_zero.generate(&mut o_zero, b"").unwrap();
        r_unreseeded.generate(&mut o_unreseeded, b"").unwrap();

        assert_ne!(o_os1, [0u8; 32]);
        assert_ne!(o_os2, [0u8; 32]);
        assert_ne!(o_os1, o_os2);
        assert_ne!(o_os1, o_zero);
        assert_ne!(o_os2, o_zero);
        assert_ne!(o_os1, o_unreseeded);
        assert_ne!(o_os2, o_unreseeded);

        r_os1.reseed_from_os(b"").unwrap();
        assert_eq!(r_os1.reseed_counter, 1);
        let mut o_empty_add = [0u8; 32];
        r_os1.generate(&mut o_empty_add, b"").unwrap();
        assert_ne!(o_empty_add, [0u8; 32]);
        assert_ne!(o_empty_add, o_os1);
    }

    #[cfg(feature = "rand-core")]
    #[test]
    fn hmac_drbg_try_rng_core_matches_generate_and_enforces_reseed_interval() {
        fn assert_try_crypto_rng<R: rand_core::TryCryptoRng>(_: &R) {}

        let entropy = [0x11u8; 32];
        let nonce = [0x22u8; 16];
        let mut direct = HmacDrbg::new(&entropy, &nonce, b"ctx");
        let mut via_trait = HmacDrbg::new(&entropy, &nonce, b"ctx");
        assert_try_crypto_rng(&via_trait);

        let mut expected_bytes = [0u8; 48];
        let mut actual_bytes = [0xCCu8; 48];
        direct.generate(&mut expected_bytes, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut actual_bytes).unwrap();
        assert_ne!(actual_bytes, [0u8; 48]);
        assert_eq!(actual_bytes, expected_bytes);

        let mut expected_u32_buf = [0u8; 4];
        direct.generate(&mut expected_u32_buf, &[]).unwrap();
        let actual_u32 = rand_core::TryRngCore::try_next_u32(&mut via_trait).unwrap();
        assert_eq!(actual_u32, u32::from_le_bytes(expected_u32_buf));

        let mut expected_u64_buf = [0u8; 8];
        direct.generate(&mut expected_u64_buf, &[]).unwrap();
        let actual_u64 = rand_core::TryRngCore::try_next_u64(&mut via_trait).unwrap();
        assert_eq!(actual_u64, u64::from_le_bytes(expected_u64_buf));

        direct.generate(&mut [], &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut []).unwrap();
        let mut after_empty_expected = [0u8; 16];
        let mut after_empty_actual = [0xCCu8; 16];
        direct.generate(&mut after_empty_expected, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut after_empty_actual).unwrap();
        assert_ne!(after_empty_actual, [0u8; 16]);
        assert_eq!(after_empty_actual, after_empty_expected);

        direct.reseed_counter = RESEED_INTERVAL;
        via_trait.reseed_counter = RESEED_INTERVAL;
        let mut expected_boundary = [0u8; 16];
        let mut boundary_buf = [0xCCu8; 16];
        direct.generate(&mut expected_boundary, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut boundary_buf).unwrap();
        assert_eq!(via_trait.reseed_counter, RESEED_INTERVAL + 1);
        assert_ne!(boundary_buf, [0u8; 16]);
        assert_eq!(boundary_buf, expected_boundary);

        let mut sentinel = [0xAAu8; 16];
        assert_eq!(
            rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut sentinel),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(sentinel, [0xAAu8; 16]);
        assert_eq!(
            rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut []),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(
            rand_core::TryRngCore::try_next_u32(&mut via_trait),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(
            rand_core::TryRngCore::try_next_u64(&mut via_trait),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(via_trait.reseed_counter, RESEED_INTERVAL + 1);

        // Comparing against `direct` after reseed proves both that the failed
        // calls left internal state intact and that TryRngCore remains synced.
        direct.reseed(&[0x99u8; 32], b"");
        via_trait.reseed(&[0x99u8; 32], b"");
        assert_eq!(via_trait.reseed_counter, 1);

        let mut expected_post_reseed = [0u8; 16];
        let mut post_reseed = [0xCCu8; 16];
        direct.generate(&mut expected_post_reseed, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut post_reseed).unwrap();
        assert_ne!(post_reseed, [0u8; 16]);
        assert_eq!(post_reseed, expected_post_reseed);
    }

    #[cfg(feature = "rand-core")]
    #[test]
    fn hash_drbg_try_rng_core_matches_generate_and_enforces_reseed_interval() {
        fn assert_try_crypto_rng<R: rand_core::TryCryptoRng>(_: &R) {}

        let entropy = [0x33u8; 32];
        let nonce = [0x44u8; 16];
        let mut direct = HashDrbg::new(&entropy, &nonce, b"ctx");
        let mut via_trait = HashDrbg::new(&entropy, &nonce, b"ctx");
        assert_try_crypto_rng(&via_trait);

        let mut expected_bytes = [0u8; 48];
        let mut actual_bytes = [0xCCu8; 48];
        direct.generate(&mut expected_bytes, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut actual_bytes).unwrap();
        assert_ne!(actual_bytes, [0u8; 48]);
        assert_eq!(actual_bytes, expected_bytes);

        let mut expected_u32_buf = [0u8; 4];
        direct.generate(&mut expected_u32_buf, &[]).unwrap();
        let actual_u32 = rand_core::TryRngCore::try_next_u32(&mut via_trait).unwrap();
        assert_eq!(actual_u32, u32::from_le_bytes(expected_u32_buf));

        let mut expected_u64_buf = [0u8; 8];
        direct.generate(&mut expected_u64_buf, &[]).unwrap();
        let actual_u64 = rand_core::TryRngCore::try_next_u64(&mut via_trait).unwrap();
        assert_eq!(actual_u64, u64::from_le_bytes(expected_u64_buf));

        direct.generate(&mut [], &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut []).unwrap();
        let mut after_empty_expected = [0u8; 16];
        let mut after_empty_actual = [0xCCu8; 16];
        direct.generate(&mut after_empty_expected, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut after_empty_actual).unwrap();
        assert_ne!(after_empty_actual, [0u8; 16]);
        assert_eq!(after_empty_actual, after_empty_expected);

        direct.reseed_counter = RESEED_INTERVAL;
        via_trait.reseed_counter = RESEED_INTERVAL;
        let mut expected_boundary = [0u8; 16];
        let mut boundary_buf = [0xCCu8; 16];
        direct.generate(&mut expected_boundary, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut boundary_buf).unwrap();
        assert_eq!(via_trait.reseed_counter, RESEED_INTERVAL + 1);
        assert_ne!(boundary_buf, [0u8; 16]);
        assert_eq!(boundary_buf, expected_boundary);

        let mut sentinel = [0x55u8; 16];
        assert_eq!(
            rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut sentinel),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(sentinel, [0x55u8; 16]);
        assert_eq!(
            rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut []),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(
            rand_core::TryRngCore::try_next_u32(&mut via_trait),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(
            rand_core::TryRngCore::try_next_u64(&mut via_trait),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(via_trait.reseed_counter, RESEED_INTERVAL + 1);

        direct.reseed(&[0x88u8; 32], b"");
        via_trait.reseed(&[0x88u8; 32], b"");
        assert_eq!(via_trait.reseed_counter, 1);

        let mut expected_post_reseed = [0u8; 16];
        let mut post_reseed = [0xCCu8; 16];
        direct.generate(&mut expected_post_reseed, &[]).unwrap();
        rand_core::TryRngCore::try_fill_bytes(&mut via_trait, &mut post_reseed).unwrap();
        assert_ne!(post_reseed, [0u8; 16]);
        assert_eq!(post_reseed, expected_post_reseed);
    }

    #[test]
    fn drbg_direct_crypto_rng_matches_generate_and_enforces_reseed_interval() {
        let entropy = [0x51u8; 32];
        let nonce = [0x62u8; 16];

        // HmacDrbg direct CryptoRng
        let mut direct_hmac = HmacDrbg::new(&entropy, &nonce, b"crypto-rng");
        let mut trait_hmac = HmacDrbg::new(&entropy, &nonce, b"crypto-rng");

        let mut expected = [0u8; 48];
        let mut actual = [0xCCu8; 48];
        direct_hmac.generate(&mut expected, &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hmac, &mut actual).unwrap();
        assert_ne!(actual, [0u8; 48]);
        assert_eq!(actual, expected);

        direct_hmac.generate(&mut [], &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hmac, &mut []).unwrap();
        let mut after_empty_exp = [0u8; 16];
        let mut after_empty_act = [0xCCu8; 16];
        direct_hmac.generate(&mut after_empty_exp, &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hmac, &mut after_empty_act).unwrap();
        assert_eq!(after_empty_act, after_empty_exp);

        direct_hmac.reseed_counter = RESEED_INTERVAL;
        trait_hmac.reseed_counter = RESEED_INTERVAL;
        let mut expected_boundary = [0u8; 16];
        let mut boundary = [0xCCu8; 16];
        direct_hmac.generate(&mut expected_boundary, &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hmac, &mut boundary).unwrap();
        assert_eq!(direct_hmac.reseed_counter, RESEED_INTERVAL + 1);
        assert_eq!(trait_hmac.reseed_counter, RESEED_INTERVAL + 1);
        assert_ne!(boundary, [0xCCu8; 16]);
        assert_ne!(boundary, [0u8; 16]);
        assert_eq!(boundary, expected_boundary);

        let mut sentinel = [0xAAu8; 16];
        assert_eq!(
            crate::rng::CryptoRng::try_fill_bytes(&mut trait_hmac, &mut sentinel),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(sentinel, [0xAAu8; 16]);
        assert_eq!(
            crate::rng::CryptoRng::try_fill_bytes(&mut trait_hmac, &mut []),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(trait_hmac.reseed_counter, RESEED_INTERVAL + 1);

        direct_hmac.reseed(&[0x99u8; 32], b"");
        trait_hmac.reseed(&[0x99u8; 32], b"");
        assert_eq!(direct_hmac.reseed_counter, 1);
        assert_eq!(trait_hmac.reseed_counter, 1);
        let mut expected_post_reseed = [0u8; 16];
        let mut post_reseed = [0xCCu8; 16];
        direct_hmac
            .generate(&mut expected_post_reseed, &[])
            .unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hmac, &mut post_reseed).unwrap();
        assert_ne!(post_reseed, [0xCCu8; 16]);
        assert_ne!(post_reseed, [0u8; 16]);
        assert_eq!(post_reseed, expected_post_reseed);
        assert_eq!(trait_hmac.reseed_counter, 2);

        // HashDrbg direct CryptoRng
        let mut direct_hash = HashDrbg::new(&entropy, &nonce, b"crypto-rng");
        let mut trait_hash = HashDrbg::new(&entropy, &nonce, b"crypto-rng");

        let mut expected_hash = [0u8; 48];
        let mut actual_hash = [0xCCu8; 48];
        direct_hash.generate(&mut expected_hash, &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hash, &mut actual_hash).unwrap();
        assert_ne!(actual_hash, [0u8; 48]);
        assert_eq!(actual_hash, expected_hash);

        direct_hash.generate(&mut [], &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hash, &mut []).unwrap();
        let mut after_empty_hash_exp = [0u8; 16];
        let mut after_empty_hash_act = [0xCCu8; 16];
        direct_hash
            .generate(&mut after_empty_hash_exp, &[])
            .unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hash, &mut after_empty_hash_act).unwrap();
        assert_eq!(after_empty_hash_act, after_empty_hash_exp);

        direct_hash.reseed_counter = RESEED_INTERVAL;
        trait_hash.reseed_counter = RESEED_INTERVAL;
        let mut expected_boundary_hash = [0u8; 16];
        let mut boundary_hash = [0xCCu8; 16];
        direct_hash
            .generate(&mut expected_boundary_hash, &[])
            .unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hash, &mut boundary_hash).unwrap();
        assert_eq!(direct_hash.reseed_counter, RESEED_INTERVAL + 1);
        assert_eq!(trait_hash.reseed_counter, RESEED_INTERVAL + 1);
        assert_ne!(boundary_hash, [0xCCu8; 16]);
        assert_ne!(boundary_hash, [0u8; 16]);
        assert_eq!(boundary_hash, expected_boundary_hash);

        let mut sentinel_hash = [0x55u8; 16];
        assert_eq!(
            crate::rng::CryptoRng::try_fill_bytes(&mut trait_hash, &mut sentinel_hash),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(sentinel_hash, [0x55u8; 16]);
        assert_eq!(
            crate::rng::CryptoRng::try_fill_bytes(&mut trait_hash, &mut []),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue
            ))
        );
        assert_eq!(trait_hash.reseed_counter, RESEED_INTERVAL + 1);

        direct_hash.reseed(&[0x88u8; 32], b"");
        trait_hash.reseed(&[0x88u8; 32], b"");
        assert_eq!(direct_hash.reseed_counter, 1);
        assert_eq!(trait_hash.reseed_counter, 1);
        let mut expected_post_reseed_hash = [0u8; 16];
        let mut post_reseed_hash = [0xCCu8; 16];
        direct_hash
            .generate(&mut expected_post_reseed_hash, &[])
            .unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut trait_hash, &mut post_reseed_hash).unwrap();
        assert_ne!(post_reseed_hash, [0xCCu8; 16]);
        assert_ne!(post_reseed_hash, [0u8; 16]);
        assert_eq!(post_reseed_hash, expected_post_reseed_hash);
        assert_eq!(trait_hash.reseed_counter, 2);
    }

    #[cfg(feature = "rand-core")]
    #[test]
    fn drbg_bridges_into_crown_crypto_rng_via_rand_core_adapter() {
        let entropy = [0x77u8; 32];
        let nonce = [0x88u8; 16];

        let mut direct_hmac = HmacDrbg::new(&entropy, &nonce, b"bridge");
        let mut bridged_hmac =
            crate::rng::RandCoreAdapter::new(HmacDrbg::new(&entropy, &nonce, b"bridge"));
        let mut bridged_hmac_unwrap = crate::rng::RandCoreAdapter::new(
            rand_core::TryRngCore::unwrap_err(HmacDrbg::new(&entropy, &nonce, b"bridge")),
        );
        let mut expected = [0u8; 40];
        let mut actual = [0xCCu8; 40];
        let mut actual_unwrap = [0xCCu8; 40];
        direct_hmac.generate(&mut expected, &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut bridged_hmac, &mut actual).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut bridged_hmac_unwrap, &mut actual_unwrap)
            .unwrap();
        assert_ne!(actual, [0u8; 40]);
        assert_eq!(actual, expected);
        assert_eq!(actual_unwrap, expected);

        bridged_hmac.inner_mut().reseed_counter = RESEED_INTERVAL + 1;
        let mut err_buf = [0xAAu8; 16];
        assert_eq!(
            crate::rng::CryptoRng::try_fill_bytes(&mut bridged_hmac, &mut err_buf),
            Err(CryptoError::RngError)
        );
        assert_eq!(err_buf, [0xAAu8; 16]);

        let mut direct_hash = HashDrbg::new(&entropy, &nonce, b"bridge");
        let mut bridged_hash =
            crate::rng::RandCoreAdapter::new(HashDrbg::new(&entropy, &nonce, b"bridge"));
        let mut bridged_hash_unwrap = crate::rng::RandCoreAdapter::new(
            rand_core::TryRngCore::unwrap_err(HashDrbg::new(&entropy, &nonce, b"bridge")),
        );
        let mut expected_hash = [0u8; 40];
        let mut actual_hash = [0xCCu8; 40];
        let mut actual_hash_unwrap = [0xCCu8; 40];
        direct_hash.generate(&mut expected_hash, &[]).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut bridged_hash, &mut actual_hash).unwrap();
        crate::rng::CryptoRng::try_fill_bytes(&mut bridged_hash_unwrap, &mut actual_hash_unwrap)
            .unwrap();
        assert_ne!(actual_hash, [0u8; 40]);
        assert_eq!(actual_hash, expected_hash);
        assert_eq!(actual_hash_unwrap, expected_hash);

        bridged_hash.inner_mut().reseed_counter = RESEED_INTERVAL + 1;
        let mut err_buf_hash = [0x55u8; 16];
        assert_eq!(
            crate::rng::CryptoRng::try_fill_bytes(&mut bridged_hash, &mut err_buf_hash),
            Err(CryptoError::RngError)
        );
        assert_eq!(err_buf_hash, [0x55u8; 16]);
    }

    #[test]
    fn drbg_max_request_size_and_min_entropy_validation() {
        let entropy = [0x11u8; 32];
        let nonce = [0x22u8; 16];

        assert_eq!(
            HmacDrbg::try_new(&[0u8; 31], &nonce, b"").unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidLength)
        );
        assert_eq!(
            HashDrbg::try_new(&[0u8; 31], &nonce, b"").unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidLength)
        );

        let mut hmac = HmacDrbg::try_new(&entropy, &nonce, b"pers").unwrap();
        let mut hash = HashDrbg::try_new(&entropy, &nonce, b"pers").unwrap();

        assert_eq!(
            hmac.try_reseed(&[0u8; 16], b""),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength
            ))
        );
        assert_eq!(
            hash.try_reseed(&[0u8; 16], b""),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength
            ))
        );
        hmac.try_reseed(&[0x33u8; 32], b"add").unwrap();
        hash.try_reseed(&[0x33u8; 32], b"add").unwrap();

        // Exactly 65536 bytes succeeds; 65537 bytes is rejected without mutating output.
        let mut max_buf = alloc::vec![0u8; MAX_BYTES_PER_REQUEST];
        hmac.generate(&mut max_buf, b"").unwrap();
        hash.generate(&mut max_buf, b"").unwrap();

        let mut over_buf = alloc::vec![0xAAu8; MAX_BYTES_PER_REQUEST + 1];
        assert_eq!(
            hmac.generate(&mut over_buf, b""),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength
            ))
        );
        assert_eq!(
            hash.generate(&mut over_buf, b""),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength
            ))
        );
        assert!(over_buf.iter().all(|&b| b == 0xAA));
    }

    /// Verify NIST SP 800-90A §10.1.1.4 step 2 (`w = Hash(0x02 || V || additional)`,
    /// `V = (V + w) mod 2^440`) on `HashDrbg::generate` with non-empty additional input.
    #[test]
    fn hash_drbg_additional_input_matches_sp800_90a_10_1_1_4() {
        let entropy = [0x01u8; 32];
        let nonce = [0x02u8; 16];
        let pers = b"nist-sp800-90a";
        let additional = b"additional-input-check";

        let mut drbg = HashDrbg::new(&entropy, &nonce, pers);
        let v_before = drbg.v;

        // Independently compute SP 800-90A §10.1.1.4 step 2 + step 3 (Hashgen).
        let mut w_in = Vec::new();
        w_in.push(0x02);
        w_in.extend_from_slice(&v_before);
        w_in.extend_from_slice(additional);
        let w = sum256(&w_in);

        let mut v_expected = v_before;
        let mut w_padded = [0u8; HASH_SEED_LEN];
        w_padded[HASH_SEED_LEN - SHA256_LEN..].copy_from_slice(&w);
        add_assign(&mut v_expected, &w_padded);

        let expected_out = hashgen(64, &v_expected);

        let mut actual_out = [0u8; 64];
        drbg.generate(&mut actual_out, additional).unwrap();
        assert_eq!(actual_out.as_slice(), expected_out.as_slice());

        // Also test wrap-around modulo 2^440 by setting V to all 0xFF.
        let mut wrap_drbg = HashDrbg::new(&entropy, &nonce, pers);
        wrap_drbg.v = [0xffu8; HASH_SEED_LEN];
        let mut w_in2 = Vec::new();
        w_in2.push(0x02);
        w_in2.extend_from_slice(&wrap_drbg.v);
        w_in2.extend_from_slice(additional);
        let w2 = sum256(&w_in2);
        let mut v_wrap_expected = [0xffu8; HASH_SEED_LEN];
        let mut w2_padded = [0u8; HASH_SEED_LEN];
        w2_padded[HASH_SEED_LEN - SHA256_LEN..].copy_from_slice(&w2);
        add_assign(&mut v_wrap_expected, &w2_padded);
        let expected_wrap_out = hashgen(32, &v_wrap_expected);

        let mut actual_wrap_out = [0u8; 32];
        wrap_drbg
            .generate(&mut actual_wrap_out, additional)
            .unwrap();
        assert_eq!(actual_wrap_out.as_slice(), expected_wrap_out.as_slice());
    }

    #[cfg(all(feature = "std", unix))]
    #[test]
    fn drbg_fork_detection_auto_reseeds_and_diverges() {
        let entropy = [0x42u8; 32];
        let nonce = [0x24u8; 16];
        let real_pid = std::process::id();

        let mut hmac_parent = HmacDrbg::new(&entropy, &nonce, b"fork");
        let mut hmac_child = HmacDrbg::new(&entropy, &nonce, b"fork");
        assert_eq!(hmac_child.pid, real_pid);
        hmac_child.pid = real_pid.wrapping_add(1);

        let mut p_out = [0u8; 32];
        let mut c_out = [0u8; 32];
        hmac_parent.generate(&mut p_out, b"").unwrap();
        hmac_child.generate(&mut c_out, b"").unwrap();
        assert_eq!(hmac_child.pid, real_pid);
        assert_ne!(p_out, c_out, "forked HmacDrbg must reseed and diverge");

        let mut hash_parent = HashDrbg::new(&entropy, &nonce, b"fork");
        let mut hash_child = HashDrbg::new(&entropy, &nonce, b"fork");
        assert_eq!(hash_child.pid, real_pid);
        hash_child.pid = real_pid.wrapping_add(1);

        let mut hp_out = [0u8; 32];
        let mut hc_out = [0u8; 32];
        hash_parent.generate(&mut hp_out, b"").unwrap();
        hash_child.generate(&mut hc_out, b"").unwrap();
        assert_eq!(hash_child.pid, real_pid);
        assert_ne!(hp_out, hc_out, "forked HashDrbg must reseed and diverge");
    }
}
