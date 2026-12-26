//! Module poly1305 implements Poly1305 one-time message authentication code as
//! specified in <https://cr.yp.to/mac/poly1305-20050329.pdf>.
//!
//! Poly1305 is a fast, one-time authentication function. It is infeasible for an
//! attacker to generate an authenticator for a message without the key. However, a
//! key must only be used for a single message. Authenticating two different
//! messages with the same key allows an attacker to forge authenticators for other
//! messages with the same key.
//!
//! Poly1305 was originally coupled with AES in order to make Poly1305-AES. AES was
//! used with a fixed key in order to generate one-time keys from an nonce.
//! However, in this package AES isn't used and the one-time key is specified
//! directly.
#[cfg(test)]
mod tests;

mod sum;
pub use sum::*;

use crate::{core::Update, utils::subtle::constant_time_eq};
use zeroize::Zeroize;

/// Sum generates an authenticator for msg using a one-time key and puts the
/// 16-byte result into out. Authenticating two different messages with the same
/// key allows an attacker to forge messages at will.
pub fn sum(msg: &[u8], key: &[u8; 32]) -> [u8; Poly1305::TAG_SIZE] {
    let mut mac = Poly1305::new(key);
    mac.write(msg);
    mac.sum()
}

/// Verify returns true if mac is a valid authenticator for m with the given key.
pub fn verify(mac: &[u8; Poly1305::TAG_SIZE], m: &[u8], key: &[u8; 32]) -> bool {
    let tmp = sum(m, key);
    constant_time_eq(&tmp, mac)
}

/// MAC is an io.Writer computing an authentication tag
/// of the data written to it.
///
/// MAC cannot be used like common hash.Hash implementations,
/// because using a poly1305 key twice breaks its security.
/// Therefore writing data to a running MAC after calling
/// Sum or Verify causes it to panic.
pub struct Poly1305 {
    mac: Mac,
    finalized: bool,
}

impl Poly1305 {
    /// TagSize is the size, in bytes, of a poly1305 authenticator.
    pub const TAG_SIZE: usize = 16;

    fn zeroize_secrets(&mut self) {
        self.mac = Mac::new(&[0u8; 32]);
        self.finalized.zeroize();
        core::hint::black_box(&self.mac);
    }

    /// New returns a new MAC computing an authentication
    /// tag of all data written to it with the given key.
    /// This allows writing the message progressively instead
    /// of passing it as a single slice. Common users should use
    /// the Sum function instead.
    ///
    /// The key must be unique for each message, as authenticating
    /// two different messages with the same key allows an attacker
    /// to forge messages at will.
    pub fn new(key: &[u8; 32]) -> Poly1305 {
        Poly1305 {
            mac: Mac::new(key),
            finalized: false,
        }
    }
    /// Size returns the number of bytes Sum will return.
    pub const fn size() -> usize {
        Self::TAG_SIZE
    }

    /// Write adds more data to the running message authentication code.
    /// It never returns an error.
    ///
    /// It must not be called after the first call of Sum or Verify.
    pub fn write(&mut self, p: &[u8]) {
        if self.finalized {
            panic!("poly1305: write to MAC after Sum or Verify");
        }
        self.mac.write(p);
    }

    /// Sum computes the authenticator of all data written to the
    /// message authentication code.
    pub fn sum(&mut self) -> [u8; Self::TAG_SIZE] {
        let tag = self.mac.sum();
        self.finalized = true;
        tag
    }

    /// Verify returns whether the authenticator of all data written to
    /// the message authentication code matches the expected value.
    pub fn verify(&mut self, expected: &[u8]) -> bool {
        let mac = self.mac.sum();
        self.finalized = true;
        constant_time_eq(&mac, expected)
    }
}

impl Update for Poly1305 {
    fn update(&mut self, data: &[u8]) {
        self.write(data);
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn poly1305_zeroize_clears_mac_state() {
        let key = [0x42u8; 32];

        let mut mac = Poly1305::new(&key);
        mac.write(b"secret payload");
        assert_ne!(mac.sum(), [0u8; Poly1305::TAG_SIZE]);
        assert!(mac.finalized);

        mac.zeroize_secrets();
        assert!(!mac.finalized);
        assert_eq!(mac.sum(), [0u8; Poly1305::TAG_SIZE]);

        // Probing non-empty inputs [0x01] and [0x02] proves both r == 0 and s == 0.
        for probe in [&[0x01u8][..], &[0x02u8][..]] {
            let mut mac_probe = Poly1305::new(&key);
            mac_probe.write(b"secret payload");
            mac_probe.zeroize_secrets();
            assert!(!mac_probe.finalized);
            mac_probe.write(probe);
            assert_eq!(mac_probe.sum(), [0u8; Poly1305::TAG_SIZE]);
        }
    }
}
