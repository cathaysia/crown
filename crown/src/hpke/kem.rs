#![forbid(unsafe_code)]
//! RFC 9180 Diffie-Hellman Key Encapsulation Mechanisms (DHKEM, Section 4.1 & Section 7.1).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

use zeroize::{Zeroize, Zeroizing};

use crate::bn::Bn;
use crate::ec::{self, CurveId, Point};
use crate::ecdh;
use crate::error::{CryptoError, CryptoResult};
use crate::hpke::kdf::{labeled_expand, labeled_extract, KdfId};
use crate::rng::Rng;
use crate::x25519;

/// HPKE Key Encapsulation Mechanism identifiers (RFC 9180 Section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum KemId {
    /// DHKEM(P-256, HKDF-SHA256) (`0x0010`).
    DhkemP256HkdfSha256 = 0x0010,
    /// DHKEM(P-384, HKDF-SHA384) (`0x0011`).
    DhkemP384HkdfSha384 = 0x0011,
    /// DHKEM(P-521, HKDF-SHA512) (`0x0012`).
    DhkemP521HkdfSha512 = 0x0012,
    /// DHKEM(X25519, HKDF-SHA256) (`0x0020`).
    DhkemX25519HkdfSha256 = 0x0020,
}

impl KemId {
    /// Wire identifier (`kem_id`) per RFC 9180 Section 7.1.
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Decode a wire KEM identifier.
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x0010 => Some(Self::DhkemP256HkdfSha256),
            0x0011 => Some(Self::DhkemP384HkdfSha384),
            0x0012 => Some(Self::DhkemP521HkdfSha512),
            0x0020 => Some(Self::DhkemX25519HkdfSha256),
            _ => None,
        }
    }

    /// Length in bytes of a KEM shared secret (`Nsecret`).
    pub const fn n_secret(self) -> usize {
        match self {
            Self::DhkemP256HkdfSha256 => 32,
            Self::DhkemP384HkdfSha384 => 48,
            Self::DhkemP521HkdfSha512 => 64,
            Self::DhkemX25519HkdfSha256 => 32,
        }
    }

    /// Length in bytes of an encapsulated key (`Nenc`).
    pub const fn n_enc(self) -> usize {
        self.n_pk()
    }

    /// Length in bytes of a serialized public key (`Npk`).
    pub const fn n_pk(self) -> usize {
        match self {
            Self::DhkemP256HkdfSha256 => 65,
            Self::DhkemP384HkdfSha384 => 97,
            Self::DhkemP521HkdfSha512 => 133,
            Self::DhkemX25519HkdfSha256 => 32,
        }
    }

    /// Length in bytes of a serialized private key (`Nsk`).
    pub const fn n_sk(self) -> usize {
        match self {
            Self::DhkemP256HkdfSha256 => 32,
            Self::DhkemP384HkdfSha384 => 48,
            Self::DhkemP521HkdfSha512 => 66,
            Self::DhkemX25519HkdfSha256 => 32,
        }
    }

    /// Internal KDF used by this DHKEM (`ExtractAndExpand` and `DeriveKeyPair`).
    pub const fn kdf(self) -> KdfId {
        match self {
            Self::DhkemP256HkdfSha256 => KdfId::HkdfSha256,
            Self::DhkemP384HkdfSha384 => KdfId::HkdfSha384,
            Self::DhkemP521HkdfSha512 => KdfId::HkdfSha512,
            Self::DhkemX25519HkdfSha256 => KdfId::HkdfSha256,
        }
    }

    /// KEM suite identifier: `b"KEM" || I2OSP(kem_id, 2)` (RFC 9180 Section 4.1).
    pub const fn suite_id(self) -> [u8; 5] {
        let [hi, lo] = self.id().to_be_bytes();
        [b'K', b'E', b'M', hi, lo]
    }

    const fn curve_id(self) -> Option<CurveId> {
        match self {
            Self::DhkemP256HkdfSha256 => Some(CurveId::P256),
            Self::DhkemP384HkdfSha384 => Some(CurveId::P384),
            Self::DhkemP521HkdfSha512 => Some(CurveId::P521),
            Self::DhkemX25519HkdfSha256 => None,
        }
    }

    /// Bitmask for the most significant byte during NIST-curve `DeriveKeyPair`
    /// rejection sampling (RFC 9180 Section 7.1.3).
    const fn dkp_bitmask(self) -> u8 {
        match self {
            Self::DhkemP256HkdfSha256 | Self::DhkemP384HkdfSha384 => 0xff,
            Self::DhkemP521HkdfSha512 => 0x01,
            Self::DhkemX25519HkdfSha256 => 0xff,
        }
    }
}

/// Serialized HPKE public key (`pkXm`, length `Npk`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HpkePublicKey(pub Vec<u8>);

impl HpkePublicKey {
    /// Wrap serialized public key bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the raw serialized public key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume and return the underlying byte vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for HpkePublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for HpkePublicKey {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// Serialized HPKE private key (`skXm`, length `Nsk`).
///
/// Zeroized on [`Drop`] and redacted in [`Debug`] output.
#[derive(Clone)]
pub struct HpkePrivateKey {
    bytes: Vec<u8>,
}

impl HpkePrivateKey {
    /// Wrap serialized private key bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrow the raw private key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Move the private key bytes into a [`Zeroizing`] buffer without copying.
    pub fn into_zeroizing(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(core::mem::take(&mut self.bytes))
    }
}

impl AsRef<[u8]> for HpkePrivateKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<Vec<u8>> for HpkePrivateKey {
    fn from(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl Drop for HpkePrivateKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl Debug for HpkePrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkePrivateKey")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// KEM shared secret (`shared_secret`, length `Nsecret`).
///
/// Zeroized on [`Drop`] and redacted in [`Debug`] output.
pub struct SharedSecret {
    bytes: Vec<u8>,
}

impl SharedSecret {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrow the shared secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl Debug for SharedSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Deterministically derive a KEM key pair `(sk, pk)` from `ikm` per RFC 9180 Section 7.1.3.
pub fn derive_key_pair(kem: KemId, ikm: &[u8]) -> CryptoResult<(HpkePrivateKey, HpkePublicKey)> {
    let suite_id = kem.suite_id();
    let kdf = kem.kdf();
    let dkp_prk = labeled_extract(kdf, &suite_id, b"", b"dkp_prk", ikm);

    match kem.curve_id() {
        None => {
            // DHKEM(X25519, HKDF-SHA256): RFC 9180 Section 7.1.3.
            let mut sk_vec = labeled_expand(kdf, &suite_id, &dkp_prk, b"sk", b"", kem.n_sk())?;
            let sk_arr: [u8; x25519::PRIVATE_KEY_SIZE] = sk_vec
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidLength)?;
            let pk_arr = x25519::public_from_private(&sk_arr);
            let sk = HpkePrivateKey::new(core::mem::take(&mut *sk_vec));
            Ok((sk, HpkePublicKey::new(pk_arr.to_vec())))
        }
        Some(curve_id) => {
            // DHKEM(P-256/P-384/P-521): rejection sampling loop per RFC 9180 Section 7.1.3.
            let curve = ec::curve(curve_id);
            let bitmask = kem.dkp_bitmask();
            for counter in 0u16..=255 {
                let mut candidate = labeled_expand(
                    kdf,
                    &suite_id,
                    &dkp_prk,
                    b"candidate",
                    &[counter as u8],
                    kem.n_sk(),
                )?;
                candidate[0] &= bitmask;
                let sk_bn = Zeroizing::new(Bn::from_be_bytes(&candidate));
                if !sk_bn.is_zero() && sk_bn.lt(&curve.n) {
                    let pk_point = ec::mul_base(&curve, &sk_bn);
                    let pk_bytes = pk_point.to_bytes_with(&curve);
                    let sk = HpkePrivateKey::new(core::mem::take(&mut *candidate));
                    return Ok((sk, HpkePublicKey::new(pk_bytes)));
                }
            }
            Err(CryptoError::StrError(
                "hpke: DeriveKeyPair rejection sampling failed",
            ))
        }
    }
}

/// Generate a fresh random KEM key pair `(sk, pk)` using `rng`.
pub fn generate_key_pair(
    kem: KemId,
    rng: &mut impl Rng,
) -> CryptoResult<(HpkePrivateKey, HpkePublicKey)> {
    let mut ikm = Zeroizing::new(vec![0u8; kem.n_sk()]);
    rng.fill_bytes(&mut ikm);
    derive_key_pair(kem, &ikm)
}

/// Deterministically encapsulate a shared secret to `pk_r` using ephemeral seed `ikm_e`.
///
/// Exposed for RFC 9180 Known-Answer Tests and callers supplying pre-sampled OS randomness.
pub fn encap_deterministic(
    kem: KemId,
    pk_r: &[u8],
    ikm_e: &[u8],
) -> CryptoResult<(SharedSecret, Vec<u8>)> {
    validate_public_key(kem, pk_r)?;
    let (sk_e, pk_e) = derive_key_pair(kem, ikm_e)?;
    let dh = dh_exchange(kem, sk_e.as_bytes(), pk_r)?;
    let enc = pk_e.into_bytes();

    let mut kem_context = Vec::with_capacity(enc.len() + pk_r.len());
    kem_context.extend_from_slice(&enc);
    kem_context.extend_from_slice(pk_r);

    let shared_secret = extract_and_expand(kem, &dh, &kem_context)?;
    Ok((shared_secret, enc))
}

/// Encapsulate a fresh shared secret to recipient public key `pk_r`.
pub fn encap(kem: KemId, pk_r: &[u8], rng: &mut impl Rng) -> CryptoResult<(SharedSecret, Vec<u8>)> {
    let mut ikm_e = Zeroizing::new(vec![0u8; kem.n_sk()]);
    rng.fill_bytes(&mut ikm_e);
    encap_deterministic(kem, pk_r, &ikm_e)
}

/// Decapsulate the shared secret from `enc` using recipient private key `sk_r`.
pub fn decap(kem: KemId, enc: &[u8], sk_r: &[u8]) -> CryptoResult<SharedSecret> {
    validate_public_key(kem, enc)?;
    let pk_rm = public_key_from_private(kem, sk_r)?;
    let dh = dh_exchange(kem, sk_r, enc)?;

    let mut kem_context = Vec::with_capacity(enc.len() + pk_rm.len());
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(&pk_rm);

    extract_and_expand(kem, &dh, &kem_context)
}

/// RFC 9180 Section 4.1 `ExtractAndExpand(dh, kem_context)`.
fn extract_and_expand(kem: KemId, dh: &[u8], kem_context: &[u8]) -> CryptoResult<SharedSecret> {
    let suite_id = kem.suite_id();
    let kdf = kem.kdf();
    let eae_prk = labeled_extract(kdf, &suite_id, b"", b"eae_prk", dh);
    let mut shared = labeled_expand(
        kdf,
        &suite_id,
        &eae_prk,
        b"shared_secret",
        kem_context,
        kem.n_secret(),
    )?;
    Ok(SharedSecret::new(core::mem::take(&mut *shared)))
}

/// Validate a serialized public key per RFC 9180 Section 7.1.1 and Section 7.1.4.
fn validate_public_key(kem: KemId, pk_bytes: &[u8]) -> CryptoResult<()> {
    match kem.curve_id() {
        None => {
            if pk_bytes.len() != x25519::PUBLIC_KEY_SIZE {
                return Err(CryptoError::InvalidParameterStr(
                    "hpke: invalid X25519 public key length",
                ));
            }
            Ok(())
        }
        Some(curve_id) => {
            let _ = parse_nist_public_key(curve_id, pk_bytes)?;
            Ok(())
        }
    }
}

/// Strictly parse an uncompressed NIST SEC1 public key (`0x04 || x || y`),
/// checking exact length, canonical coordinates (`x < p`, `y < p`), non-infinity,
/// and curve membership (RFC 9180 Section 7.1.4).
fn parse_nist_public_key(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Point> {
    let curve = ec::curve(curve_id);
    let coord_len = ec::field_bytes(&curve);
    if bytes.len() != 1 + 2 * coord_len || bytes[0] != 0x04 {
        return Err(CryptoError::InvalidParameterStr(
            "hpke: invalid uncompressed EC public key encoding",
        ));
    }

    let x = Bn::from_be_bytes(&bytes[1..1 + coord_len]);
    let y = Bn::from_be_bytes(&bytes[1 + coord_len..]);
    if !x.lt(&curve.p) || !y.lt(&curve.p) {
        return Err(CryptoError::InvalidParameterStr(
            "hpke: EC public key coordinate out of field range",
        ));
    }

    let point = Point {
        x,
        y,
        infinity: false,
    };
    if point.is_infinity() || !point.is_on_curve(&curve) {
        return Err(CryptoError::InvalidParameterStr(
            "hpke: EC public key is not on curve",
        ));
    }

    Ok(point)
}

/// Deserialize and validate a private scalar for NIST curves (`1 <= d < order`).
fn parse_nist_private_key(curve_id: CurveId, bytes: &[u8]) -> CryptoResult<Zeroizing<Bn>> {
    let curve = ec::curve(curve_id);
    let expected = ec::field_bytes(&curve);
    if bytes.len() != expected {
        return Err(CryptoError::InvalidKeySize {
            expected: "curve scalar size",
            actual: bytes.len(),
        });
    }
    let d = Zeroizing::new(Bn::from_be_bytes(bytes));
    if d.is_zero() || !d.lt(&curve.n) {
        return Err(CryptoError::InvalidParameterStr(
            "hpke: EC private key out of range",
        ));
    }
    Ok(d)
}

/// Compute serialized public key `pk(sk)` from serialized private key `sk`.
fn public_key_from_private(kem: KemId, sk_bytes: &[u8]) -> CryptoResult<Vec<u8>> {
    match kem.curve_id() {
        None => {
            let sk_arr: &[u8; x25519::PRIVATE_KEY_SIZE] =
                sk_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeySize {
                        expected: "32",
                        actual: sk_bytes.len(),
                    })?;
            Ok(x25519::public_from_private(sk_arr).to_vec())
        }
        Some(curve_id) => {
            let d = parse_nist_private_key(curve_id, sk_bytes)?;
            let curve = ec::curve(curve_id);
            Ok(ec::mul_base(&curve, &d).to_bytes_with(&curve))
        }
    }
}

/// Perform `DH(sk, pk)` with full input and output validation per RFC 9180 Section 7.1.4.
fn dh_exchange(kem: KemId, sk_bytes: &[u8], pk_bytes: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
    match kem.curve_id() {
        None => {
            let sk_arr: &[u8; x25519::PRIVATE_KEY_SIZE] =
                sk_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeySize {
                        expected: "32",
                        actual: sk_bytes.len(),
                    })?;
            let pk_arr: &[u8; x25519::PUBLIC_KEY_SIZE] = pk_bytes.try_into().map_err(|_| {
                CryptoError::InvalidParameterStr("hpke: invalid X25519 public key length")
            })?;
            let shared = Zeroizing::new(x25519::x25519(sk_arr, pk_arr).ok_or(
                CryptoError::InvalidParameterStr("hpke: low-order X25519 public key"),
            )?);
            Ok(Zeroizing::new(shared.to_vec()))
        }
        Some(curve_id) => {
            let d = parse_nist_private_key(curve_id, sk_bytes)?;
            let peer = parse_nist_public_key(curve_id, pk_bytes)?;
            let shared = ecdh::agree(curve_id, &d, &peer)?;
            Ok(Zeroizing::new(shared))
        }
    }
}
