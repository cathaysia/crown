//! Finite-field Diffie-Hellman (RFC 3526 MODP and RFC 7919 ffdhe groups).
//!
//! [`DhPublicKey::from_bytes`] and [`DhPrivateKey::diffie_hellman`] reject
//! public values `y <= 1` and `y >= p - 1` per RFC 2631 / NIST SP 800-56A.

use crate::error::{CryptoError, CryptoResult};
use crate::internal::bn::Bn;
use crate::rng::CryptoRng;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Finite-field Diffie-Hellman domain parameters `(p, g)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhParams {
    p: Bn,
    g: Bn,
}

impl DhParams {
    /// RFC 3526 §3 — 2048-bit MODP Group (`g = 2`).
    pub fn modp2048() -> Self {
        let p_hex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";
        let p = bn_hex(p_hex);
        let g = Bn::from_u64(2);
        Self { p, g }
    }

    /// RFC 7919 ffdhe groups (2048..=8192 bits, `g = 2`), or `None` for
    /// unsupported sizes.
    pub fn ffdhe(bits: usize) -> Option<Self> {
        const TABLE: &[(usize, &str)] = &[
            (
                2048,
                concat!(
                    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
                    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
                    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
                    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
                    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
                    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
                    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
                    "c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff"
                ),
            ),
            (
                3072,
                concat!(
                    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
                    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
                    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
                    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
                    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
                    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
                    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
                    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
                    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
                    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
                    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
                    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b66c62e37ffffffffffffffff"
                ),
            ),
            (
                4096,
                concat!(
                    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
                    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
                    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
                    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
                    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
                    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
                    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
                    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
                    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
                    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
                    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
                    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb",
                    "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a",
                    "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038",
                    "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf",
                    "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e655f6affffffffffffffff"
                ),
            ),
            (
                6144,
                concat!(
                    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
                    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
                    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
                    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
                    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
                    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
                    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
                    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
                    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
                    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
                    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
                    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb",
                    "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a",
                    "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038",
                    "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf",
                    "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a",
                    "4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c",
                    "b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477",
                    "a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e",
                    "7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992",
                    "eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c",
                    "d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117",
                    "8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69",
                    "62a69526d43161c1a41d570d7938dad4a40e329cd0e40e65ffffffffffffffff"
                ),
            ),
            (
                8192,
                concat!(
                    "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695",
                    "a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a",
                    "d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935",
                    "984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a",
                    "bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4",
                    "ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61",
                    "9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005",
                    "c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b",
                    "bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c",
                    "aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff",
                    "5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e",
                    "0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb",
                    "7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a",
                    "7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038",
                    "092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf",
                    "8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a",
                    "4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c",
                    "b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477",
                    "a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e",
                    "7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992",
                    "eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c",
                    "d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117",
                    "8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69",
                    "62a69526d43161c1a41d570d7938dad4a40e329ccff46aaa36ad004cf600c838",
                    "1e425a31d951ae64fdb23fcec9509d43687feb69edd1cc5e0b8cc3bdf64b10ef",
                    "86b63142a3ab8829555b2f747c932665cb2c0f1cc01bd70229388839d2af05e4",
                    "54504ac78b7582822846c0ba35c35f5c59160cc046fd8251541fc68c9c86b022",
                    "bb7099876a460e7451a8a93109703fee1c217e6c3826e52c51aa691e0e423cfc",
                    "99e9e31650c1217b624816cdad9a95f9d5b8019488d9c0a0a1fe3075a577e231",
                    "83f81d4a3f2fa4571efc8ce0ba8a4fe8b6855dfe72b0a66eded2fbabfbe58a30",
                    "fafabe1c5d71a87e2f741ef8c1fe86fea6bbfde530677f0d97d11d49f7a8443d",
                    "0822e506a9f4614e011e2a94838ff88cd68c8bb7c5c6424cffffffffffffffff"
                ),
            ),
        ];
        let (_, p_hex) = TABLE.iter().copied().find(|(l, _)| *l == bits)?;
        Some(Self {
            p: bn_hex(p_hex),
            g: Bn::from_u64(2),
        })
    }

    /// Construct custom DH domain parameters from big-endian `(p, g)`.
    ///
    /// Requires an odd modulus `p` of at least 512 bits (and at most 16384 bits)
    /// and a generator `2 <= g <= p - 2`.
    pub fn from_components(p: &[u8], g: &[u8]) -> CryptoResult<Self> {
        let p = Bn::from_be_bytes(p);
        let g = Bn::from_be_bytes(g);
        if !p.is_odd() || !(512..=16_384).contains(&p.bit_len()) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        let pm1 = p.sub(&Bn::one())?;
        if g.is_zero() || g.is_one() || !g.lt(&pm1) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        Ok(Self { p, g })
    }

    /// Minimal big-endian bytes of the modulus `p`.
    pub fn p_bytes(&self) -> Vec<u8> {
        self.p.to_be_bytes()
    }

    /// Minimal big-endian bytes of the generator `g`.
    pub fn g_bytes(&self) -> Vec<u8> {
        self.g.to_be_bytes()
    }

    /// Bit length of the modulus `p`.
    pub fn modulus_bits(&self) -> usize {
        self.p.bit_len()
    }
}

/// Finite-field Diffie-Hellman shared secret (zeroized on drop).
pub struct DhSharedSecret(Vec<u8>);

impl DhSharedSecret {
    fn zeroize_secrets(&mut self) {
        self.0.zeroize();
    }

    /// Raw big-endian shared secret bytes (padded to the modulus byte length).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Byte length of the shared secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the shared secret has zero length.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for DhSharedSecret {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl core::fmt::Debug for DhSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DhSharedSecret")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl Drop for DhSharedSecret {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for DhSharedSecret {}

impl PartialEq for DhSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        crate::utils::subtle::constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for DhSharedSecret {}

/// Finite-field Diffie-Hellman public key bound to its [`DhParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhPublicKey {
    params: DhParams,
    y: Bn,
}

impl DhPublicKey {
    /// Parse a big-endian public key `y` under `params`, rejecting `y <= 1` or `y >= p - 1`.
    pub fn from_bytes(params: DhParams, bytes: &[u8]) -> CryptoResult<Self> {
        let y = Bn::from_be_bytes(bytes);
        check_public(&y, &params.p)?;
        Ok(Self { params, y })
    }

    /// Serialize `y` as big-endian bytes left-padded to the modulus byte length.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.y
            .to_be_bytes_padded(self.params.p.byte_len())
            .expect("validated DH public key fits modulus width")
    }

    /// Domain parameters bound to this public key.
    pub fn params(&self) -> &DhParams {
        &self.params
    }
}

/// Finite-field Diffie-Hellman private key bound to its [`DhParams`].
#[derive(Clone)]
pub struct DhPrivateKey {
    params: DhParams,
    x: Bn,
}

impl core::fmt::Debug for DhPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DhPrivateKey")
            .field("modulus_bits", &self.params.modulus_bits())
            .finish_non_exhaustive()
    }
}

impl Drop for DhPrivateKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for DhPrivateKey {}

impl PartialEq for DhPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        if self.params != other.params {
            return false;
        }
        let a = self.to_bytes();
        let b = other.to_bytes();
        crate::utils::subtle::constant_time_eq(&a, &b)
    }
}

impl Eq for DhPrivateKey {}

impl DhPrivateKey {
    fn zeroize_secrets(&mut self) {
        self.x.zeroize();
    }

    /// Generate a DH private key uniformly in `[2, p - 2]` under `params`.
    pub fn generate(params: DhParams, rng: &mut impl CryptoRng) -> CryptoResult<Self> {
        let pm1 = params.p.sub(&Bn::one())?;
        let p_bits = params.p.bit_len();
        let buf_len = p_bits.div_ceil(8);
        let excess_bits = buf_len * 8 - p_bits;
        let mut buf = Zeroizing::new(vec![0u8; buf_len]);
        for _ in 0..256 {
            rng.try_fill_bytes(&mut buf)?;
            if excess_bits > 0 {
                buf[0] &= 0xffu8 >> excess_bits;
            }
            let mut x = Bn::from_be_bytes(&buf);
            if x.ct_in_range_1_to(&pm1) && !x.is_one() {
                let key = Self {
                    params: params.clone(),
                    x,
                };
                let y = key.params.g.mod_pow_odd_consttime(&key.x, &key.params.p)?;
                check_public(&y, &key.params.p)?;
                return Ok(key);
            }
            x.zeroize();
        }
        Err(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidScalar,
        ))
    }

    /// Parse a big-endian private key `x` under `params`, validating `1 < x < p - 1`.
    pub fn from_bytes(params: DhParams, bytes: &[u8]) -> CryptoResult<Self> {
        let mut x = Bn::from_be_bytes(bytes);
        let pm1 = params.p.sub(&Bn::one())?;
        if !x.ct_in_range_1_to(&pm1) || x.is_one() {
            x.zeroize();
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        Ok(Self { params, x })
    }

    /// Export the private key as big-endian bytes padded to the modulus byte length.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let len = self.params.p.byte_len();
        let mut out = Zeroizing::new(vec![0u8; len]);
        for i in 0..len {
            let limb = self.x.limbs.get(i / 8).copied().unwrap_or(0);
            out[len - 1 - i] = (limb >> ((i % 8) * 8)) as u8;
        }
        out
    }

    /// Domain parameters bound to this private key.
    pub fn params(&self) -> &DhParams {
        &self.params
    }

    /// Derive the corresponding public key `g^x mod p`.
    #[must_use]
    pub fn public_key(&self) -> DhPublicKey {
        let y = self
            .params
            .g
            .mod_pow_odd_consttime(&self.x, &self.params.p)
            .expect("validated DH modulus is odd");
        DhPublicKey {
            params: self.params.clone(),
            y,
        }
    }

    /// Compute the shared secret `peer^x mod p`.
    #[must_use = "result must be used"]
    pub fn diffie_hellman(&self, peer: &DhPublicKey) -> CryptoResult<DhSharedSecret> {
        if self.params != peer.params {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::Mismatch));
        }
        check_public(&peer.y, &self.params.p)?;
        let s = Zeroizing::new(peer.y.mod_pow_odd_consttime(&self.x, &self.params.p)?);
        check_public(&s, &self.params.p)?;
        let bytes = s.to_be_bytes_padded_ct(self.params.p.byte_len())?;
        Ok(DhSharedSecret(bytes))
    }
}

fn bn_hex(s: &str) -> Bn {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    Bn::from_be_bytes(&bytes)
}

/// Reject `y <= 1` or `y >= p - 1` (small-subgroup / trivial values).
fn check_public(y: &Bn, p: &Bn) -> CryptoResult<()> {
    if y.is_zero() || y.is_one() {
        return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
    }
    let one = Bn::one();
    let pm1 = p.sub(&one)?;
    if !y.lt(&pm1) {
        return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CounterRng(u64);
    impl CryptoRng for CounterRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn ffdhe_groups() {
        for bits in [2048usize, 3072, 4096, 6144, 8192] {
            let params = DhParams::ffdhe(bits).unwrap();
            assert_eq!(params.modulus_bits(), bits, "ffdhe{bits} p size");
            assert!(params.p.is_odd());
            assert_eq!(params.g_bytes(), alloc::vec![2u8]);
            assert!(DhParams::ffdhe(bits - 1).is_none());
        }
        assert!(DhParams::ffdhe(1024).is_none());
    }

    // The leading and trailing 128 bytes of the RFC 7919 ffdhe2048
    // prime (cross-checked against OpenSSL's `group:ffdhe2048` output).
    #[test]
    fn ffdhe2048_known_value() {
        let params = DhParams::ffdhe(2048).unwrap();
        let head = "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A";
        let tail = "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F619172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF";
        let bytes = params.p_bytes();
        assert_eq!(bytes.len(), 256);
        let head_b: Vec<u8> = (0..head.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&head[i..i + 2], 16).unwrap())
            .collect();
        let tail_b: Vec<u8> = (0..tail.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&tail[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(&bytes[..head_b.len()], &head_b[..]);
        assert_eq!(&bytes[bytes.len() - tail_b.len()..], &tail_b[..]);
    }

    #[test]
    fn ffdhe_generate_agree_roundtrip() {
        let params = DhParams::ffdhe(2048).unwrap();
        let mut rng = CounterRng(0xfeed_face_dead_beef);
        let sk1 = DhPrivateKey::generate(params.clone(), &mut rng).unwrap();
        let sk2 = DhPrivateKey::generate(params, &mut rng).unwrap();
        let s1 = sk1.diffie_hellman(&sk2.public_key()).unwrap();
        let s2 = sk2.diffie_hellman(&sk1.public_key()).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(s1.as_bytes(), s2.as_bytes());
        assert_eq!(s1.len(), 256);
        assert!(!s1.is_empty());
    }

    #[test]
    fn modp2048_params() {
        let params = DhParams::modp2048();
        assert_eq!(params.modulus_bits(), 2048);
        assert!(params.p.is_odd());
        assert_eq!(params.g, Bn::from_u64(2));
        // p ≡ 7 (mod 8) for RFC 3526 MODP 2048
        let pmod8 = params.p.modulus(&Bn::from_u64(8));
        assert_eq!(pmod8, Bn::from_u64(7));
        let rt = DhParams::from_components(&params.p_bytes(), &params.g_bytes()).unwrap();
        assert_eq!(rt, params);
    }

    #[test]
    fn generate_agree_roundtrip() {
        let params = DhParams::modp2048();
        let mut rng = CounterRng(0x0123_4567_89ab_cdef);
        let sk1 = DhPrivateKey::generate(params.clone(), &mut rng).unwrap();
        let sk2 = DhPrivateKey::generate(params.clone(), &mut rng).unwrap();

        let sk1_rt = DhPrivateKey::from_bytes(params.clone(), &sk1.to_bytes()).unwrap();
        assert_eq!(sk1, sk1_rt);
        assert_ne!(sk1, sk2);

        let pk1 = sk1.public_key();
        let pk2 = sk2.public_key();
        assert_eq!(pk1.params(), &params);
        assert_eq!(sk1.params(), &params);
        let pk2_rt = DhPublicKey::from_bytes(params, &pk2.to_bytes()).unwrap();
        assert_eq!(pk2_rt, pk2);
        assert_eq!(pk2.to_bytes().len(), 256);

        let s1 = sk1.diffie_hellman(&pk2_rt).unwrap();
        let s2 = sk2.diffie_hellman(&pk1).unwrap();
        assert_eq!(s1, s2);
    }

    #[test]
    fn rejects_trivial_publics_and_invalid_privates() {
        struct ConstRng(u8);
        impl CryptoRng for ConstRng {
            fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
                out.fill(self.0);
                Ok(())
            }
        }

        let params = DhParams::modp2048();
        let pm1 = params.p.sub(&Bn::one()).unwrap().to_be_bytes();
        let p_bytes = params.p_bytes();

        for small in [&[][..], &[0u8][..], &[1u8][..]] {
            assert_eq!(
                DhPublicKey::from_bytes(params.clone(), small).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
            assert_eq!(
                DhPrivateKey::from_bytes(params.clone(), small).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
        }
        for large in [&pm1[..], &p_bytes[..]] {
            assert_eq!(
                DhPublicKey::from_bytes(params.clone(), large).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
            assert_eq!(
                DhPrivateKey::from_bytes(params.clone(), large).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::OutOfRange)
            );
        }

        // Broken RNG must fail key generation rather than producing a degenerate key.
        assert_eq!(
            DhPrivateKey::generate(params.clone(), &mut ConstRng(0x00)).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar)
        );
        assert_eq!(
            DhPrivateKey::generate(params, &mut ConstRng(0xff)).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::InvalidScalar)
        );

        // Valid custom params check: reject even, tiny (< 512 bits), and bad generators (0, 1, p-1, p).
        assert_eq!(
            DhParams::from_components(&[2], &[2]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DhParams::from_components(&[4], &[2]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DhParams::from_components(&[23], &[5]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DhParams::from_components(&p_bytes, &[0]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DhParams::from_components(&p_bytes, &[1]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DhParams::from_components(&p_bytes, &pm1).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        assert_eq!(
            DhParams::from_components(&p_bytes, &p_bytes).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
        let mut p512 = alloc::vec![0xffu8; 64];
        p512[0] = 0x80;
        assert!(DhParams::from_components(&p512, &[2]).is_ok());
        assert_eq!(
            DhParams::from_components(&p512, &[0xff; 64]).unwrap_err(),
            CryptoError::InvalidParameter(crate::error::ParameterError::InvalidDomain)
        );
    }

    #[test]
    fn rejects_params_mismatch() {
        let mut rng = CounterRng(0x1337_cafe_beef_0001);
        let modp = DhParams::modp2048();
        let ffdhe = DhParams::ffdhe(2048).unwrap();
        let sk_modp = DhPrivateKey::generate(modp, &mut rng).unwrap();
        let sk_ffdhe = DhPrivateKey::generate(ffdhe, &mut rng).unwrap();

        assert_eq!(
            sk_modp.diffie_hellman(&sk_ffdhe.public_key()).unwrap_err(),
            CryptoError::InvalidKey(crate::error::KeyError::Mismatch)
        );
    }

    #[test]
    fn debug_redaction_and_zeroize() {
        assert!(core::mem::needs_drop::<DhPrivateKey>());
        assert!(core::mem::needs_drop::<DhSharedSecret>());

        let params = DhParams::modp2048();
        let mut rng = CounterRng(0x4242_4242_4242_4242);
        let mut sk1 = DhPrivateKey::generate(params.clone(), &mut rng).unwrap();
        let sk2 = DhPrivateKey::generate(params, &mut rng).unwrap();
        let mut secret = sk1.diffie_hellman(&sk2.public_key()).unwrap();

        let sk_fmt = alloc::format!("{sk1:?}");
        assert_eq!(sk_fmt, "DhPrivateKey { modulus_bits: 2048, .. }");
        for &limb in &sk1.x.limbs {
            assert!(!sk_fmt.contains(&alloc::format!("{limb}")));
            assert!(!sk_fmt.contains(&alloc::format!("{limb:x}")));
        }

        let sec_fmt = alloc::format!("{secret:?}");
        assert_eq!(sec_fmt, "DhSharedSecret { len: 256, .. }");

        assert!(!sk1.x.is_zero());
        sk1.zeroize_secrets();
        assert!(sk1.x.is_zero());

        assert!(secret.0.iter().any(|&b| b != 0));
        secret.zeroize_secrets();
        assert!(secret.0.iter().all(|&b| b == 0));
    }
}
