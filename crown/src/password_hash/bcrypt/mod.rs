//! Module bcrypt implements Provos and Mazières's bcrypt adaptive hashing
//! algorithm. See <http://www.usenix.org/event/usenix99/provos/provos.pdf>
//!

mod base64;
use base64::*;

#[cfg(test)]
mod tests;

use alloc::format;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    block::blowfish::{expand_key, Blowfish as BlowfishCipher},
    block::BlockCipher,
    error::{CryptoError, CryptoResult},
    utils::subtle::constant_time_eq,
};

/// Minimum allowed bcrypt work factor (`2^4` rounds).
pub const MIN_COST: u32 = 4;
/// Maximum allowed bcrypt work factor (`2^31` rounds).
pub const MAX_COST: u32 = 31;
/// Default bcrypt work factor (`2^10` rounds).
pub const DEFAULT_COST: u32 = 10;

const MAJOR_VERSION: u8 = b'2';
#[cfg(feature = "getrandom")]
const MINOR_VERSION: u8 = b'a';
#[cfg(feature = "getrandom")]
const MAX_SALT_SIZE: usize = 16;
const MAX_CRYPTED_HASH_SIZE: usize = 23;
const ENCODED_SALT_SIZE: usize = 22;
const ENCODED_HASH_SIZE: usize = 31;
const MIN_HASH_SIZE: usize = 59;

// Magic cipher data for bcrypt
const MAGIC_CIPHER_DATA: [u8; 24] = [
    0x4f, 0x72, 0x70, 0x68, 0x65, 0x61, 0x6e, 0x42, 0x65, 0x68, 0x6f, 0x6c, 0x64, 0x65, 0x72, 0x53,
    0x63, 0x72, 0x79, 0x44, 0x6f, 0x75, 0x62, 0x74,
];

// Hashed password structure
#[derive(Clone)]
struct Hashed {
    hash: Vec<u8>,
    salt: Vec<u8>,
    cost: u32,
    major: u8,
    minor: u8,
}

impl core::fmt::Debug for Hashed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hashed")
            .field("hash", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .field("cost", &self.cost)
            .field("major", &self.major)
            .field("minor", &self.minor)
            .finish()
    }
}

impl Zeroize for Hashed {
    fn zeroize(&mut self) {
        self.hash.as_mut_slice().zeroize();
        self.salt.as_mut_slice().zeroize();
        self.cost.zeroize();
        self.major.zeroize();
        self.minor.zeroize();
    }
}

impl Drop for Hashed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct BcryptCipher(BlowfishCipher);

impl Zeroize for BcryptCipher {
    fn zeroize(&mut self) {
        // Overwrite the Blowfish P-array and S-boxes with a fixed,
        // password-independent schedule so password-derived state does not
        // linger in this slot on drop.
        if let Ok(clean) = BlowfishCipher::new(&[0u8]) {
            self.0 = clean;
            core::hint::black_box(&self.0);
        }
    }
}

impl Drop for BcryptCipher {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Hashed {
    fn new() -> Self {
        Self {
            hash: Vec::new(),
            salt: Vec::new(),
            cost: 0,
            major: 0,
            minor: 0,
        }
    }

    fn to_hash(&self) -> Vec<u8> {
        let mut arr = Vec::with_capacity(60);
        arr.push(b'$');
        arr.push(self.major);

        let mut n = 2;
        if self.minor != 0 {
            arr.push(self.minor);
            n = 3;
        }

        arr.push(b'$');
        n += 1;

        let cost_str = format!("{:02}", self.cost);
        arr.extend_from_slice(cost_str.as_bytes());
        n += 2;

        arr.push(b'$');
        n += 1;

        arr.extend_from_slice(&self.salt);
        n += ENCODED_SALT_SIZE;

        arr.extend_from_slice(&self.hash);
        n += ENCODED_HASH_SIZE;

        arr.truncate(n);
        arr
    }

    fn decode_version(&mut self, sbytes: &[u8]) -> CryptoResult<usize> {
        if sbytes.is_empty() || sbytes[0] != b'$' {
            return Err(CryptoError::InvalidHashPrefix(
                sbytes.first().copied().unwrap_or(0),
            ));
        }
        if sbytes.len() < 4 {
            return Err(CryptoError::HashTooShort);
        }
        if sbytes[1] > MAJOR_VERSION {
            return Err(CryptoError::HashVersionTooNew(sbytes[1]));
        }
        if sbytes[1] != MAJOR_VERSION {
            return Err(CryptoError::InvalidHashPrefix(sbytes[1]));
        }
        self.major = MAJOR_VERSION;
        if sbytes[2] == b'$' {
            self.minor = 0;
            return Ok(3);
        }
        if !matches!(sbytes[2], b'a' | b'b' | b'x' | b'y') {
            return Err(CryptoError::InvalidHashPrefix(sbytes[2]));
        }
        if sbytes[3] != b'$' {
            return Err(CryptoError::InvalidHashPrefix(sbytes[3]));
        }
        self.minor = sbytes[2];
        Ok(4)
    }

    fn decode_cost(&mut self, sbytes: &[u8]) -> CryptoResult<usize> {
        if sbytes.len() < 3
            || sbytes[2] != b'$'
            || !sbytes[0].is_ascii_digit()
            || !sbytes[1].is_ascii_digit()
        {
            return Err(CryptoError::InvalidCost(0));
        }
        let cost = u32::from(sbytes[0] - b'0') * 10 + u32::from(sbytes[1] - b'0');
        check_cost(cost)?;
        self.cost = cost;
        Ok(3)
    }
}

// Public API functions

/// Generate a bcrypt hash from a password with the given cost.
///
/// Draws the salt from the operating system CSPRNG (`getrandom`).
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
pub fn generate_from_password(password: &[u8], cost: u32) -> Result<Vec<u8>, CryptoError> {
    if password.len() > 72 {
        return Err(CryptoError::PasswordTooLong);
    }
    let p = new_from_password(password, cost)?;
    Ok(p.to_hash())
}

/// Compare a bcrypt hashed password with its possible plaintext equivalent
pub fn compare_hash_and_password(hashed_password: &[u8], password: &[u8]) -> CryptoResult<()> {
    // bcrypt only mixes the first 72 bytes and then a NUL. Rejecting longer
    // passwords (the same limit as `generate_from_password`) stops `P` from
    // verifying as `P || extra`.
    if password.len() > 72 {
        return Err(CryptoError::PasswordTooLong);
    }
    let p = new_from_hash(hashed_password)?;

    let other_hash = bcrypt(password, p.cost, &p.salt)?;

    let other_p = Hashed {
        hash: other_hash,
        salt: p.salt.clone(),
        cost: p.cost,
        major: p.major,
        minor: p.minor,
    };

    let expected = Zeroizing::new(p.to_hash());
    let actual = Zeroizing::new(other_p.to_hash());

    if constant_time_eq(&expected, &actual) {
        Ok(())
    } else {
        Err(CryptoError::MismatchedHashAndPassword)
    }
}

/// Return the hashing cost used to create the given hashed password
pub fn cost(hashed_password: &[u8]) -> Result<u32, CryptoError> {
    let p = new_from_hash(hashed_password)?;
    Ok(p.cost)
}

// Internal helper functions

#[cfg(feature = "getrandom")]
fn new_from_password(password: &[u8], cost: u32) -> Result<Hashed, CryptoError> {
    let cost = if cost < MIN_COST { DEFAULT_COST } else { cost };

    let mut p = Hashed::new();
    p.major = MAJOR_VERSION;
    p.minor = MINOR_VERSION;

    check_cost(cost)?;
    p.cost = cost;

    let mut unencoded_salt = zeroize::Zeroizing::new([0u8; MAX_SALT_SIZE]);
    crate::rng::fill_os_random(&mut unencoded_salt[..])?;

    p.salt = base64_encode(&unencoded_salt[..]);
    let hash = bcrypt(password, p.cost, &p.salt)?;
    p.hash = hash;

    Ok(p)
}

fn new_from_hash(hashed_secret: &[u8]) -> Result<Hashed, CryptoError> {
    if hashed_secret.len() < MIN_HASH_SIZE {
        return Err(CryptoError::HashTooShort);
    }

    let mut p = Hashed::new();
    let n = p.decode_version(hashed_secret)?;
    // `$2$cc$` + 22 + 31 = 59; `$2a$cc$` + 22 + 31 = 60. Anything else is
    // truncated or has trailing garbage.
    let expected = if p.minor == 0 { 59 } else { 60 };
    if hashed_secret.len() < expected {
        return Err(CryptoError::HashTooShort);
    }
    if hashed_secret.len() != expected {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidValue,
        ));
    }

    let hashed_secret = &hashed_secret[n..];
    let n = p.decode_cost(hashed_secret)?;
    let hashed_secret = &hashed_secret[n..];
    if hashed_secret.len() != ENCODED_SALT_SIZE + ENCODED_HASH_SIZE {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidLength,
        ));
    }

    p.salt = hashed_secret[..ENCODED_SALT_SIZE].to_vec();
    p.hash = hashed_secret[ENCODED_SALT_SIZE..].to_vec();

    Ok(p)
}

fn bcrypt(password: &[u8], cost: u32, salt: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut cipher_data = Zeroizing::new(MAGIC_CIPHER_DATA);

    let c = expensive_blowfish_setup(password, cost, salt)?;

    for i in (0..24).step_by(8) {
        for _ in 0..64 {
            c.0.encrypt_block(&mut cipher_data[i..i + 8])?;
        }
    }

    let hsh = base64_encode(&cipher_data[..MAX_CRYPTED_HASH_SIZE]);
    Ok(hsh)
}

fn expensive_blowfish_setup(
    key: &[u8],
    cost: u32,
    salt: &[u8],
) -> Result<BcryptCipher, CryptoError> {
    let csalt = Zeroizing::new(base64_decode(salt)?);

    let mut ckey = Zeroizing::new(Vec::with_capacity(key.len() + 1));
    ckey.extend_from_slice(key);
    ckey.push(0);

    let mut c = BcryptCipher(
        BlowfishCipher::new_salted(&ckey, &csalt).map_err(|_| CryptoError::InvalidCost(cost))?,
    );

    let rounds = 1u64 << cost;
    for _ in 0..rounds {
        expand_key(&ckey, &mut c.0);
        expand_key(&csalt, &mut c.0);
    }

    Ok(c)
}

fn check_cost(cost: u32) -> CryptoResult<()> {
    if !(MIN_COST..=MAX_COST).contains(&cost) {
        Err(CryptoError::InvalidCost(cost))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn hashed_debug_redacts_secrets_and_zeroize_clears_fields() {
        let mut h =
            new_from_hash(b"$2a$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga").unwrap();
        let dbg = format!("{h:?}");
        assert!(dbg.contains(r#"hash: "[REDACTED]""#));
        assert!(dbg.contains(r#"salt: "[REDACTED]""#));
        assert!(!dbg.contains(&format!("{:?}", h.hash)));
        assert!(!dbg.contains(&format!("{:?}", h.salt)));

        assert!(h.hash.iter().any(|&b| b != 0));
        assert!(h.salt.iter().any(|&b| b != 0));
        assert_eq!(h.cost, 10);
        assert_eq!(h.major, b'2');
        assert_eq!(h.minor, b'a');

        let hash_len = h.hash.len();
        let salt_len = h.salt.len();
        h.zeroize();
        assert_eq!(h.hash, alloc::vec![0u8; hash_len]);
        assert_eq!(h.salt, alloc::vec![0u8; salt_len]);
        assert_eq!(h.cost, 0);
        assert_eq!(h.major, 0);
        assert_eq!(h.minor, 0);
    }

    #[test]
    fn bcrypt_cipher_zeroize_scrubs_blowfish_state() {
        let mut c =
            expensive_blowfish_setup(b"top-secret-password", MIN_COST, b"XajjQvNhvvRt5GSeFk1xFe")
                .unwrap();
        let baseline = BlowfishCipher::new(&[0u8]).unwrap();

        let probe = *b"OrpheanB";
        let mut before = probe;
        c.0.encrypt_block(&mut before).unwrap();
        let mut clean_ct = probe;
        baseline.encrypt_block(&mut clean_ct).unwrap();
        assert_ne!(before, clean_ct);

        c.zeroize();
        let mut after = probe;
        c.0.encrypt_block(&mut after).unwrap();
        assert_eq!(after, clean_ct);
    }
}
