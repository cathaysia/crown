//! PBES2: Password-Based Encryption Scheme 2 (PKCS #5 v2.1 / RFC 8018 §6.2).
//!
//! Key and IV are derived together from the password via the selected KDF:
//! `dk = KDF(pass, salt)` of length `key_len + iv_len`, then
//! `key = dk[..key_len]`, `iv = dk[key_len..key_len+iv_len]`.
//! The IV is prepended to the ciphertext: output = `iv || CBC(pt || pkcs7_pad)`.

use crate::block::aes::Aes;
use crate::block::des::TripleDes;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha1::new as new_sha1;
use crate::hash::sha256::new256;
use crate::hash::sha512::{new384, new512};
use crate::modes::cbc::Cbc;
use crate::modes::{BlockDecryptor, BlockEncryptor};
use crate::padding::Padding;
use crate::padding::Pkcs7;
use crate::password_hash::pbkdf2;

use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Hash algorithm identifiers usable with the PBES2 KDFs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashId {
    /// SHA-1 digest.
    Sha1,
    /// SHA-256 digest.
    Sha256,
    /// SHA-384 digest.
    Sha384,
    /// SHA-512 digest.
    Sha512,
}

/// Supported PBES2 ciphers (PKCS #5 v2.1 `encryptionScheme`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pbes2Cipher {
    /// AES-128 in CBC mode.
    Aes128Cbc,
    /// AES-256 in CBC mode.
    Aes256Cbc,
    /// 3-key Triple-DES in EDE-CBC mode.
    DesEde3Cbc,
}

impl Pbes2Cipher {
    const fn key_len(self) -> usize {
        match self {
            Pbes2Cipher::Aes128Cbc => 16,
            Pbes2Cipher::Aes256Cbc => 32,
            Pbes2Cipher::DesEde3Cbc => 24,
        }
    }

    const fn block_size(self) -> usize {
        match self {
            Pbes2Cipher::Aes128Cbc | Pbes2Cipher::Aes256Cbc => 16,
            Pbes2Cipher::DesEde3Cbc => 8,
        }
    }
}

/// Supported PBES2 key derivation functions.
/// PBKDF2 is the PKCS #5 required scheme; HKDF is the PKCS #5 v2.1 optional one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pbes2Kdf {
    /// PBKDF2-HMAC key derivation with explicit iteration count.
    Pbkdf2 {
        /// Underlying HMAC digest algorithm.
        hash: HashId,
        /// Iteration count (`> 0`).
        iterations: u32,
    },
    /// HKDF key derivation (reserved per PKCS #5 v2.1).
    Hkdf {
        /// Underlying HMAC digest algorithm.
        hash: HashId,
    },
}

fn pbkdf2_derive(
    pass: &[u8],
    salt: &[u8],
    iterations: u32,
    hash: HashId,
    out_len: usize,
) -> Vec<u8> {
    match hash {
        HashId::Sha1 => pbkdf2::key::<20, _, _>(pass, salt, iterations, out_len, new_sha1),
        HashId::Sha256 => pbkdf2::key::<32, _, _>(pass, salt, iterations, out_len, new256),
        HashId::Sha384 => pbkdf2::key::<48, _, _>(pass, salt, iterations, out_len, new384),
        HashId::Sha512 => pbkdf2::key::<64, _, _>(pass, salt, iterations, out_len, new512),
    }
}

type DerivedKeyIv = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Derive `key_len + iv_len` bytes and split into (key, iv).
fn derive_key_iv(
    pass: &[u8],
    salt: &[u8],
    kdf: &Pbes2Kdf,
    cipher: Pbes2Cipher,
) -> CryptoResult<DerivedKeyIv> {
    let key_len = cipher.key_len();
    let iv_len = cipher.block_size();
    let total = key_len + iv_len;

    let dk = Zeroizing::new(match kdf {
        Pbes2Kdf::Pbkdf2 { hash, iterations } => {
            if *iterations == 0 {
                return Err(CryptoError::InvalidParameter(
                    crate::error::ParameterError::InvalidCost,
                ));
            }
            pbkdf2_derive(pass, salt, *iterations, *hash, total)
        }
        Pbes2Kdf::Hkdf { .. } => {
            return Err(CryptoError::UnsupportedOperation(
                "HKDF PBES2 is not implemented; use Pbkdf2",
            ));
        }
    });

    let key = Zeroizing::new(dk[..key_len].to_vec());
    let iv = Zeroizing::new(dk[key_len..].to_vec());
    Ok((key, iv))
}

fn cbc_encrypt(key: &[u8], iv: &[u8], cipher: Pbes2Cipher, buf: &mut [u8]) -> CryptoResult<()> {
    match cipher {
        Pbes2Cipher::Aes128Cbc | Pbes2Cipher::Aes256Cbc => {
            let mut enc = Aes::new(key)?.to_cbc_enc(iv)?;
            enc.encrypt(buf)
        }
        Pbes2Cipher::DesEde3Cbc => {
            let mut enc = TripleDes::new(key)?.to_cbc_enc(iv)?;
            enc.encrypt(buf)
        }
    }
}

fn cbc_decrypt(key: &[u8], iv: &[u8], cipher: Pbes2Cipher, buf: &mut [u8]) -> CryptoResult<()> {
    match cipher {
        Pbes2Cipher::Aes128Cbc | Pbes2Cipher::Aes256Cbc => {
            let mut dec = Aes::new(key)?.to_cbc_dec(iv)?;
            dec.decrypt(buf)
        }
        Pbes2Cipher::DesEde3Cbc => {
            let mut dec = TripleDes::new(key)?.to_cbc_dec(iv)?;
            dec.decrypt(buf)
        }
    }
}

/// Encrypt `pt` under `pass`/`salt` with the given KDF and cipher.
///
/// Returns `iv || ciphertext` (IV is the last `block_size` bytes of the KDF
/// output, prepended to the CBC of PKCS#7-padded plaintext).
pub fn pbes2_encrypt(
    pass: &[u8],
    salt: &[u8],
    kdf: &Pbes2Kdf,
    cipher: Pbes2Cipher,
    pt: &[u8],
) -> CryptoResult<Vec<u8>> {
    let iv_len = cipher.block_size();
    let pad_len = iv_len - (pt.len() % iv_len);
    let (key, mut iv) = derive_key_iv(pass, salt, kdf, cipher)?;

    // Build iv || pt in a single buffer, then PKCS#7-pad the final block and
    // CBC-encrypt the ciphertext region in place.
    let mut out = Vec::with_capacity(iv_len + pt.len() + pad_len);
    out.extend_from_slice(&iv);
    iv.zeroize();
    out.extend_from_slice(pt);
    out.resize(out.len() + pad_len, 0);
    let (iv_prefix, ct) = out.split_at_mut(iv_len);
    let last_block_start = ct.len() - iv_len;
    Pkcs7.pad(&mut ct[last_block_start..], pt.len() - last_block_start)?;
    cbc_encrypt(&key, iv_prefix, cipher, ct)?;
    Ok(out)
}

/// Decrypt `ct = iv || ciphertext` produced by [`pbes2_encrypt`].
pub fn pbes2_decrypt(
    pass: &[u8],
    salt: &[u8],
    kdf: &Pbes2Kdf,
    cipher: Pbes2Cipher,
    ct: &[u8],
) -> CryptoResult<Vec<u8>> {
    let iv_len = cipher.block_size();
    if ct.len() < iv_len + iv_len {
        // need at least IV + one ciphertext block
        return Err(CryptoError::InvalidLength);
    }
    if !(ct.len() - iv_len).is_multiple_of(iv_len) {
        return Err(CryptoError::InvalidLength);
    }

    let (key, _iv) = derive_key_iv(pass, salt, kdf, cipher)?;
    let iv = &ct[..iv_len];
    let mut buf = Zeroizing::new(ct[iv_len..].to_vec());
    cbc_decrypt(&key, iv, cipher, &mut buf)?;
    let last_block_start = buf.len() - iv_len;
    let tail_len = Pkcs7.unpad(&buf[last_block_start..])?.len();
    let unpadded = last_block_start + tail_len;
    buf[unpadded..].zeroize();
    buf.truncate(unpadded);
    Ok(core::mem::take(&mut *buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kdf_sha256(iter: u32) -> Pbes2Kdf {
        Pbes2Kdf::Pbkdf2 {
            hash: HashId::Sha256,
            iterations: iter,
        }
    }

    #[test]
    fn roundtrip_aes128_cbc() {
        let pass = b"correct horse battery staple";
        let salt = [0x11u8; 8];
        let pt = b"attack at dawn";
        let iters = if cfg!(miri) { 4 } else { 1000 };
        let ct =
            pbes2_encrypt(pass, &salt, &kdf_sha256(iters), Pbes2Cipher::Aes128Cbc, pt).unwrap();
        assert_eq!(ct.len(), 32);
        assert_ne!(&ct[16..], pt);
        let got =
            pbes2_decrypt(pass, &salt, &kdf_sha256(iters), Pbes2Cipher::Aes128Cbc, &ct).unwrap();
        assert_eq!(got, pt);
    }

    #[test]
    fn roundtrip_aes256_cbc() {
        let pass = b"password";
        let salt = [0x22u8; 16];
        let pt = b"hello world, this is a longer plaintext for AES-256-CBC!!";
        let iters = if cfg!(miri) { 4 } else { 500 };
        let ct =
            pbes2_encrypt(pass, &salt, &kdf_sha256(iters), Pbes2Cipher::Aes256Cbc, pt).unwrap();
        let got =
            pbes2_decrypt(pass, &salt, &kdf_sha256(iters), Pbes2Cipher::Aes256Cbc, &ct).unwrap();
        assert_eq!(got, pt);
    }

    #[test]
    fn roundtrip_des_ede3_cbc() {
        let pass = b"3des-pass";
        let salt = [0x33u8; 8];
        let pt = b"short";
        let iters = if cfg!(miri) { 4 } else { 200 };
        let ct =
            pbes2_encrypt(pass, &salt, &kdf_sha256(iters), Pbes2Cipher::DesEde3Cbc, pt).unwrap();
        let got = pbes2_decrypt(
            pass,
            &salt,
            &kdf_sha256(iters),
            Pbes2Cipher::DesEde3Cbc,
            &ct,
        )
        .unwrap();
        assert_eq!(got, pt);
    }

    #[test]
    fn large_multi_block_payload_roundtrip() {
        // Exercises payloads > 255 bytes (e.g., PKCS#8 RSA key material) across block alignments.
        let pass = b"pkcs8-passphrase";
        let salt = [0x7Au8; 16];
        let kdf = kdf_sha256(if cfg!(miri) { 2 } else { 16 });
        let lens: &[usize] = if cfg!(miri) {
            &[255, 256, 257]
        } else {
            &[255, 256, 257, 1536]
        };
        for &len in lens {
            let pt: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
                .collect();
            for cipher in [
                Pbes2Cipher::Aes128Cbc,
                Pbes2Cipher::Aes256Cbc,
                Pbes2Cipher::DesEde3Cbc,
            ] {
                let ct = pbes2_encrypt(pass, &salt, &kdf, cipher, &pt).unwrap();
                let got = pbes2_decrypt(pass, &salt, &kdf, cipher, &ct).unwrap();
                assert_eq!(got, pt);
            }
        }
    }

    #[test]
    fn roundtrip_sha1_kdf() {
        let pass = b"pw";
        let salt = b"salt1234";
        let pt = b"payload";
        let kdf = Pbes2Kdf::Pbkdf2 {
            hash: HashId::Sha1,
            iterations: if cfg!(miri) { 4 } else { 100 },
        };
        let ct = pbes2_encrypt(pass, salt, &kdf, Pbes2Cipher::Aes128Cbc, pt).unwrap();
        let got = pbes2_decrypt(pass, salt, &kdf, Pbes2Cipher::Aes128Cbc, &ct).unwrap();
        assert_eq!(got, pt);
    }

    #[test]
    fn wrong_password_fails() {
        let salt = [0x44u8; 8];
        let pt = b"secret data";
        let iters = if cfg!(miri) { 4 } else { 50 };
        let ct = pbes2_encrypt(
            b"right",
            &salt,
            &kdf_sha256(iters),
            Pbes2Cipher::Aes128Cbc,
            pt,
        )
        .unwrap();
        assert_eq!(
            pbes2_decrypt(
                b"wrong",
                &salt,
                &kdf_sha256(iters),
                Pbes2Cipher::Aes128Cbc,
                &ct
            ),
            Err(CryptoError::UnpadError)
        );
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let salt = [0x55u8; 8];
        let ct = pbes2_encrypt(b"p", &salt, &kdf_sha256(10), Pbes2Cipher::Aes128Cbc, b"").unwrap();
        let got = pbes2_decrypt(b"p", &salt, &kdf_sha256(10), Pbes2Cipher::Aes128Cbc, &ct).unwrap();
        assert_eq!(got, b"");
    }

    #[test]
    fn pbkdf2_matches_password_hash_kat() {
        // Known PBKDF2-HMAC-SHA256("password", "salt", c=2) prefix (RFC 7914 / NIST).
        const EXPECTED_PREFIX: [u8; 20] = [
            0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0,
            0x6d, 0xd0, 0x2a, 0x30, 0x3f, 0x8e,
        ];
        let pass = b"password";
        let salt = b"salt";
        let kdf = Pbes2Kdf::Pbkdf2 {
            hash: HashId::Sha256,
            iterations: 2,
        };
        let (key, iv) = derive_key_iv(pass, salt, &kdf, Pbes2Cipher::Aes128Cbc).unwrap();
        assert_eq!(&key[..], &EXPECTED_PREFIX[..16]);
        assert_eq!(&iv[..4], &EXPECTED_PREFIX[16..20]);
        assert_eq!(iv.len(), 16);
    }

    #[test]
    fn hkdf_unsupported() {
        let kdf = Pbes2Kdf::Hkdf {
            hash: HashId::Sha256,
        };
        assert!(matches!(
            pbes2_encrypt(b"p", b"s", &kdf, Pbes2Cipher::Aes128Cbc, b"x"),
            Err(CryptoError::UnsupportedOperation(_))
        ));
        assert!(matches!(
            pbes2_decrypt(b"p", b"s", &kdf, Pbes2Cipher::Aes128Cbc, &[0u8; 32]),
            Err(CryptoError::UnsupportedOperation(_))
        ));
    }
}
