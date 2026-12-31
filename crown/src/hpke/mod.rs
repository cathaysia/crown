//! Hybrid Public Key Encryption (HPKE, RFC 9180).
//!
//! Implements RFC 9180 Base Mode (`mode_base = 0x00`), stateful encryption/decryption
//! contexts ([`SenderContext`], [`ReceiverContext`]), secret export, and single-shot
//! [`seal`] / [`open`] APIs.
//!
//! # Supported Algorithms
//!
//! - **KEMs** ([`KemId`]): `DHKEM(P-256, HKDF-SHA256)`, `DHKEM(P-384, HKDF-SHA384)`,
//!   `DHKEM(P-521, HKDF-SHA512)`, `DHKEM(X25519, HKDF-SHA256)`
//! - **KDFs** ([`KdfId`]): `HKDF-SHA256`, `HKDF-SHA384`, `HKDF-SHA512`
//! - **AEADs** ([`AeadId`]): `AES-128-GCM`, `AES-256-GCM`, `ChaCha20Poly1305`

mod kdf;
mod kem;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

use zeroize::{Zeroize, Zeroizing};

use crate::aead::chacha20poly1305::ChaCha20Poly1305;
use crate::aead::gcm::AesGcm;
use crate::aead::Aead;
use crate::error::{CryptoError, CryptoResult};
use crate::hpke::kdf::{labeled_expand, labeled_extract};
use crate::rng::CryptoRng;

pub use kdf::KdfId;
pub use kem::{
    decap, derive_key_pair, encap, encap_deterministic, generate_key_pair, HpkePrivateKey,
    HpkePublicKey, KemId, SharedSecret,
};

/// HPKE Base mode identifier (`mode_base = 0x00`, RFC 9180 Section 5.1).
const MODE_BASE: u8 = 0x00;

/// Nonce length (`Nn`) in bytes for all supported AEAD algorithms.
const NONCE_LEN: usize = 12;

/// Authentication tag length (`Nt`) in bytes for all supported AEAD algorithms.
const TAG_LEN: usize = 16;

/// HPKE AEAD algorithm identifiers (RFC 9180 Section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
#[non_exhaustive]
pub enum AeadId {
    /// AES-128-GCM (`0x0001`).
    Aes128Gcm = 0x0001,
    /// AES-256-GCM (`0x0002`).
    Aes256Gcm = 0x0002,
    /// ChaCha20Poly1305 (`0x0003`).
    ChaCha20Poly1305 = 0x0003,
}

impl AeadId {
    /// Wire identifier (`aead_id`) per RFC 9180 Section 7.3.
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Decode a wire AEAD identifier.
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::Aes128Gcm),
            0x0002 => Some(Self::Aes256Gcm),
            0x0003 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Symmetric key length `Nk` in bytes.
    pub const fn n_k(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Nonce length `Nn` in bytes.
    pub const fn n_n(self) -> usize {
        NONCE_LEN
    }

    /// Authentication tag length `Nt` in bytes.
    pub const fn n_t(self) -> usize {
        TAG_LEN
    }
}

/// Complete HPKE ciphersuite `(KEM, KDF, AEAD)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HpkeSuite {
    /// Key Encapsulation Mechanism.
    pub kem: KemId,
    /// Key Derivation Function for the HPKE key schedule and secret exporter.
    pub kdf: KdfId,
    /// Authenticated Encryption with Associated Data algorithm.
    pub aead: AeadId,
}

impl HpkeSuite {
    /// Create a new HPKE ciphersuite.
    pub const fn new(kem: KemId, kdf: KdfId, aead: AeadId) -> Self {
        Self { kem, kdf, aead }
    }

    /// HPKE suite identifier: `b"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`
    /// (RFC 9180 Section 5.1).
    pub const fn suite_id(self) -> [u8; 10] {
        let [k0, k1] = self.kem.id().to_be_bytes();
        let [d0, d1] = self.kdf.id().to_be_bytes();
        let [a0, a1] = self.aead.id().to_be_bytes();
        [b'H', b'P', b'K', b'E', k0, k1, d0, d1, a0, a1]
    }
}

/// Cached HPKE AEAD so seal/open do not rebuild the AES key schedule per message.
#[allow(clippy::large_enum_variant)]
enum HpkeAead {
    AesGcm(AesGcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

/// Internal RFC 9180 encryption/export context state shared by sender and receiver.
struct HpkeContext {
    suite: HpkeSuite,
    aead: HpkeAead,
    /// Retained only so RFC 9180 key-schedule vectors can check `key`.
    #[cfg(test)]
    key: Vec<u8>,
    base_nonce: [u8; NONCE_LEN],
    exporter_secret: Vec<u8>,
    seq: u64,
}

impl HpkeContext {
    /// RFC 9180 Section 5.1 `KeySchedule(mode_base, shared_secret, info, "", "")`.
    fn key_schedule_base(
        suite: HpkeSuite,
        shared_secret: &SharedSecret,
        info: &[u8],
    ) -> CryptoResult<Self> {
        let suite_id = suite.suite_id();
        let kdf = suite.kdf;

        let psk_id_hash = labeled_extract(kdf, &suite_id, b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(kdf, &suite_id, b"", b"info_hash", info);

        let mut key_schedule_context = Vec::with_capacity(1 + psk_id_hash.len() + info_hash.len());
        key_schedule_context.push(MODE_BASE);
        key_schedule_context.extend_from_slice(&psk_id_hash);
        key_schedule_context.extend_from_slice(&info_hash);

        let secret = labeled_extract(kdf, &suite_id, shared_secret.as_bytes(), b"secret", b"");

        let mut key = labeled_expand(
            kdf,
            &suite_id,
            &secret,
            b"key",
            &key_schedule_context,
            suite.aead.n_k(),
        )?;
        let base_nonce_vec = labeled_expand(
            kdf,
            &suite_id,
            &secret,
            b"base_nonce",
            &key_schedule_context,
            suite.aead.n_n(),
        )?;
        let mut exporter_secret = labeled_expand(
            kdf,
            &suite_id,
            &secret,
            b"exp",
            &key_schedule_context,
            kdf.n_h(),
        )?;

        let mut base_nonce = [0u8; NONCE_LEN];
        base_nonce.copy_from_slice(&base_nonce_vec);

        let aead = match suite.aead {
            AeadId::Aes128Gcm | AeadId::Aes256Gcm => HpkeAead::AesGcm(AesGcm::new(&key)?),
            AeadId::ChaCha20Poly1305 => HpkeAead::ChaCha20Poly1305(ChaCha20Poly1305::new(&key)?),
        };
        #[cfg(test)]
        let key_bytes = key.to_vec();
        key.zeroize();

        Ok(Self {
            suite,
            aead,
            #[cfg(test)]
            key: key_bytes,
            base_nonce,
            exporter_secret: core::mem::take(&mut *exporter_secret),
            seq: 0,
        })
    }

    /// Compute the per-message nonce `base_nonce XOR I2OSP(seq, Nn)`.
    fn compute_nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = self.base_nonce;
        let seq_bytes = self.seq.to_be_bytes();
        for (n, &s) in nonce[NONCE_LEN - 8..].iter_mut().zip(seq_bytes.iter()) {
            *n ^= s;
        }
        nonce
    }

    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        if self.seq == u64::MAX {
            return Err(CryptoError::CounterOverflow);
        }

        let mut nonce = self.compute_nonce();
        let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
        buf.extend_from_slice(plaintext);

        let res = match &self.aead {
            HpkeAead::AesGcm(cipher) => cipher.seal_in_place_append_tag(&mut buf, &nonce, aad),
            HpkeAead::ChaCha20Poly1305(cipher) => {
                cipher.seal_in_place_append_tag(&mut buf, &nonce, aad)
            }
        };
        nonce.zeroize();
        res?;

        self.seq += 1;
        Ok(buf)
    }

    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        if self.seq == u64::MAX {
            return Err(CryptoError::CounterOverflow);
        }
        if ciphertext.len() < TAG_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }

        let mut nonce = self.compute_nonce();
        let mut buf = Vec::from(ciphertext);

        let res = match &self.aead {
            HpkeAead::AesGcm(cipher) => {
                cipher.open_in_place(&mut buf, &nonce, aad).map(|p| p.len())
            }
            HpkeAead::ChaCha20Poly1305(cipher) => {
                cipher.open_in_place(&mut buf, &nonce, aad).map(|p| p.len())
            }
        };
        nonce.zeroize();

        match res {
            Ok(plain_len) => {
                buf.truncate(plain_len);
                self.seq += 1;
                Ok(buf)
            }
            Err(err) => {
                buf.zeroize();
                Err(err)
            }
        }
    }

    /// RFC 9180 Section 5.3 `Context.Export(exporter_context, L)`.
    fn export(&self, exporter_context: &[u8], len: usize) -> CryptoResult<Zeroizing<Vec<u8>>> {
        labeled_expand(
            self.suite.kdf,
            &self.suite.suite_id(),
            &self.exporter_secret,
            b"sec",
            exporter_context,
            len,
        )
    }
}

impl Drop for HpkeContext {
    fn drop(&mut self) {
        #[cfg(test)]
        self.key.zeroize();
        self.base_nonce.zeroize();
        self.exporter_secret.zeroize();
        self.seq.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for HpkeContext {}

/// Stateful HPKE sender encryption context (RFC 9180 Section 5.2).
///
/// Zeroizes all keying material on [`Drop`] and redacts secrets in [`Debug`].
pub struct SenderContext {
    inner: HpkeContext,
}

impl SenderContext {
    /// Encrypt and authenticate `plaintext` with associated data `aad`,
    /// advancing the internal sequence number on success.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.inner.seal(aad, plaintext)
    }

    /// Export a secret of `len` bytes bound to `exporter_context` (RFC 9180 Section 5.3).
    #[must_use = "exported secrets must be used and are zeroized when dropped"]
    pub fn export(&self, exporter_context: &[u8], len: usize) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.inner.export(exporter_context, len)
    }

    /// Return the current message sequence number.
    pub fn seq(&self) -> u64 {
        self.inner.seq
    }

    /// Return the HPKE ciphersuite for this context.
    pub fn suite(&self) -> HpkeSuite {
        self.inner.suite
    }
}

impl Debug for SenderContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderContext")
            .field("suite", &self.inner.suite)
            .field("seq", &self.inner.seq)
            .finish_non_exhaustive()
    }
}

/// Stateful HPKE receiver decryption context (RFC 9180 Section 5.2).
///
/// Zeroizes all keying material on [`Drop`] and redacts secrets in [`Debug`].
pub struct ReceiverContext {
    inner: HpkeContext,
}

impl ReceiverContext {
    /// Decrypt and authenticate `ciphertext` with associated data `aad`.
    ///
    /// On authentication failure the sequence number is NOT incremented (RFC 9180 Section 5.2).
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.inner.open(aad, ciphertext)
    }

    /// Export a secret of `len` bytes bound to `exporter_context` (RFC 9180 Section 5.3).
    #[must_use = "exported secrets must be used and are zeroized when dropped"]
    pub fn export(&self, exporter_context: &[u8], len: usize) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.inner.export(exporter_context, len)
    }

    /// Return the current message sequence number.
    pub fn seq(&self) -> u64 {
        self.inner.seq
    }

    /// Return the HPKE ciphersuite for this context.
    pub fn suite(&self) -> HpkeSuite {
        self.inner.suite
    }
}

impl Debug for ReceiverContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiverContext")
            .field("suite", &self.inner.suite)
            .field("seq", &self.inner.seq)
            .finish_non_exhaustive()
    }
}

/// Establish a Base-mode HPKE sender context (`SetupBaseS`, RFC 9180 Section 5.1.1).
///
/// Returns `(enc, sender_context)`.
pub fn setup_base_sender(
    suite: HpkeSuite,
    pk_r: &[u8],
    info: &[u8],
    rng: &mut impl CryptoRng,
) -> CryptoResult<(Vec<u8>, SenderContext)> {
    let mut ikm_e = Zeroizing::new(alloc::vec![0u8; suite.kem.n_sk()]);
    rng.try_fill_bytes(&mut ikm_e)?;
    setup_base_sender_deterministic(suite, pk_r, info, &ikm_e)
}

/// Establish a Base-mode HPKE sender context deterministically from ephemeral seed `ikm_e`.
///
/// Returns `(enc, sender_context)`.
pub fn setup_base_sender_deterministic(
    suite: HpkeSuite,
    pk_r: &[u8],
    info: &[u8],
    ikm_e: &[u8],
) -> CryptoResult<(Vec<u8>, SenderContext)> {
    let (shared_secret, enc) = encap_deterministic(suite.kem, pk_r, ikm_e)?;
    let inner = HpkeContext::key_schedule_base(suite, &shared_secret, info)?;
    Ok((enc, SenderContext { inner }))
}

/// Establish a Base-mode HPKE receiver context (`SetupBaseR`, RFC 9180 Section 5.1.1).
pub fn setup_base_receiver(
    suite: HpkeSuite,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
) -> CryptoResult<ReceiverContext> {
    let shared_secret = decap(suite.kem, enc, sk_r)?;
    let inner = HpkeContext::key_schedule_base(suite, &shared_secret, info)?;
    Ok(ReceiverContext { inner })
}

/// Single-shot Base-mode HPKE encryption (`SealBase`, RFC 9180 Section 6.1).
///
/// Returns `(enc, ciphertext)`.
pub fn seal(
    suite: HpkeSuite,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    let (enc, mut ctx) = setup_base_sender(suite, pk_r, info, rng)?;
    let ct = ctx.seal(aad, plaintext)?;
    Ok((enc, ct))
}

/// Single-shot Base-mode HPKE decryption (`OpenBase`, RFC 9180 Section 6.1).
pub fn open(
    suite: HpkeSuite,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> CryptoResult<Vec<u8>> {
    let mut ctx = setup_base_receiver(suite, enc, sk_r, info)?;
    ctx.open(aad, ciphertext)
}
