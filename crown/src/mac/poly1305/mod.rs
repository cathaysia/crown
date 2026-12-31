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
//! used with a fixed key in order to generate one-time keys from a nonce.
//! However, in this module AES isn't used and the one-time key is specified
//! directly.
#[cfg(test)]
mod tests;

mod sum;
use sum::*;

use crate::core::Update;
use crate::mac::Mac as MacTrait;

/// Generates and returns a 16-byte Poly1305 authenticator for `msg` using a
/// one-time 32-byte `key`. Authenticating two different messages with the same
/// key allows an attacker to forge messages at will.
#[must_use]
pub fn sum(msg: &[u8], key: &[u8; 32]) -> [u8; Poly1305::TAG_SIZE] {
    let mut mac = Poly1305::new(key);
    mac.update(msg);
    mac.finalize()
}

/// Returns `true` if `mac` is a valid Poly1305 authenticator for `m` under the
/// given one-time `key`.
#[must_use]
pub fn verify(mac: &[u8; Poly1305::TAG_SIZE], m: &[u8], key: &[u8; 32]) -> bool {
    let mut state = Poly1305::new(key);
    state.update(m);
    state.verify(mac).is_ok()
}

/// Streaming Poly1305 one-time message authentication code.
///
/// Feed message bytes via [`Update::update`] and consume the state via
/// [`Mac::finalize`](crate::mac::Mac::finalize) or
/// [`Mac::verify`](crate::mac::Mac::verify). Consuming `self` on finalization
/// prevents accidentally updating or reusing a one-time Poly1305 key at compile
/// time, and [`Drop`] zeroizes the underlying key material.
pub struct Poly1305 {
    mac: Mac,
}

impl core::fmt::Debug for Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Poly1305").finish_non_exhaustive()
    }
}

impl Poly1305 {
    /// Size, in bytes, of a Poly1305 authenticator (16).
    pub const TAG_SIZE: usize = 16;

    fn zeroize_secrets(&mut self) {
        self.mac = Mac::new(&[0u8; 32]);
        core::hint::black_box(&self.mac);
    }

    /// Creates a new streaming Poly1305 MAC computing an authentication tag of
    /// all data fed via [`Update::update`] with the given one-time `key`.
    /// For single-buffer messages, prefer [`sum`].
    ///
    /// The key must be unique for each message, as authenticating
    /// two different messages with the same key allows an attacker
    /// to forge messages at will.
    pub fn new(key: &[u8; 32]) -> Poly1305 {
        Poly1305 { mac: Mac::new(key) }
    }

    /// Return the size, in bytes, of a Poly1305 authenticator.
    pub const fn size() -> usize {
        Self::TAG_SIZE
    }
}

impl Update for Poly1305 {
    fn update(&mut self, data: &[u8]) {
        self.mac.write(data);
    }
}

impl MacTrait<16> for Poly1305 {
    fn finalize(self) -> [u8; 16] {
        self.mac.sum()
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for Poly1305 {}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn poly1305_zeroize_clears_mac_state() {
        let key = [0x42u8; 32];

        let mut mac = Poly1305::new(&key);
        mac.update(b"secret payload");
        assert_ne!(mac.mac.sum(), [0u8; Poly1305::TAG_SIZE]);

        mac.zeroize_secrets();
        assert_eq!(mac.finalize(), [0u8; Poly1305::TAG_SIZE]);

        // Probing non-empty inputs [0x01] and [0x02] proves both r == 0 and s == 0.
        for probe in [&[0x01u8][..], &[0x02u8][..]] {
            let mut mac_probe = Poly1305::new(&key);
            mac_probe.update(b"secret payload");
            mac_probe.zeroize_secrets();
            mac_probe.update(probe);
            assert_eq!(mac_probe.finalize(), [0u8; Poly1305::TAG_SIZE]);
        }
    }
}
