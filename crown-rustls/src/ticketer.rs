//! Session ticket encryption backed by `crown` AEAD and `rustls::ticketer::TicketRotator`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};
use core::sync::atomic::{AtomicUsize, Ordering};

use crown::aead::chacha20poly1305::ChaCha20Poly1305;
use crown::aead::Aead;
use crown::rng::fill_os_random;
use rustls::crypto::GetRandomFailed;
use rustls::server::ProducesTickets;
use rustls::ticketer::TicketRotator;
use rustls::Error;
use zeroize::{Zeroize, Zeroizing};

const KEY_NAME_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MIN_TICKET_LEN: usize = KEY_NAME_LEN + NONCE_LEN + TAG_LEN;

/// Rotation period in seconds (6 hours). `TicketRotator` keeps the current
/// and previous ticketers, yielding a total ticket lifetime of 12 hours.
const ROTATION_SECS: u32 = 6 * 60 * 60;
const TICKET_LIFETIME_SECS: u32 = 12 * 60 * 60;

/// A concrete, automatically rotating TLS session ticket generator backed by `crown`.
#[derive(Debug)]
pub struct Ticketer {}

impl Ticketer {
    /// Create a rotating TLS session [`ProducesTickets`] implementation backed by
    /// ChaCha20-Poly1305 with a 12-hour ticket lifetime and 6-hour key rotation.
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Result<Arc<dyn ProducesTickets>, Error> {
        Ok(Arc::new(TicketRotator::new(
            ROTATION_SECS,
            make_ticket_generator,
        )?))
    }
}

fn make_ticket_generator() -> Result<Box<dyn ProducesTickets>, GetRandomFailed> {
    Ok(Box::new(AeadTicketer::new()?))
}

/// Stateless AEAD ticket encrypter/decrypter using ChaCha20-Poly1305.
///
/// Wire format: `key_name (16 bytes) || nonce (12 bytes) || ciphertext || tag (16 bytes)`,
/// with `key_name` bound as additional authenticated data (AAD).
struct AeadTicketer {
    aead: ChaCha20Poly1305,
    key_name: [u8; KEY_NAME_LEN],
    lifetime: u32,
    maximum_ciphertext_len: AtomicUsize,
}

impl AeadTicketer {
    fn new() -> Result<Self, GetRandomFailed> {
        let mut key = Zeroizing::new([0u8; ChaCha20Poly1305::KEY_SIZE]);
        fill_os_random(&mut *key).map_err(|_| GetRandomFailed)?;
        let aead = ChaCha20Poly1305::new(&*key).map_err(|_| GetRandomFailed)?;

        let mut key_name = [0u8; KEY_NAME_LEN];
        fill_os_random(&mut key_name).map_err(|_| GetRandomFailed)?;

        Ok(Self {
            aead,
            key_name,
            lifetime: TICKET_LIFETIME_SECS,
            maximum_ciphertext_len: AtomicUsize::new(0),
        })
    }
}

impl Drop for AeadTicketer {
    fn drop(&mut self) {
        self.key_name.zeroize();
    }
}

impl ProducesTickets for AeadTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.lifetime
    }

    fn encrypt(&self, message: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
        fill_os_random(&mut *nonce).ok()?;

        let total_len = KEY_NAME_LEN
            .checked_add(NONCE_LEN)?
            .checked_add(message.len())?
            .checked_add(TAG_LEN)?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&self.key_name);
        out.extend_from_slice(&*nonce);
        out.extend_from_slice(message);

        let tag = self
            .aead
            .seal_in_place_separate_tag(
                &mut out[KEY_NAME_LEN + NONCE_LEN..],
                &*nonce,
                &self.key_name,
            )
            .ok()?;
        out.extend_from_slice(&tag);

        self.maximum_ciphertext_len
            .fetch_max(out.len(), Ordering::SeqCst);
        Some(out)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        if ciphertext.len() < MIN_TICKET_LEN
            || ciphertext.len() > self.maximum_ciphertext_len.load(Ordering::SeqCst)
        {
            return None;
        }

        let (alleged_key_name, rest) = ciphertext.split_at(KEY_NAME_LEN);
        let (nonce, payload_and_tag) = rest.split_at(NONCE_LEN);

        if !ct_eq(&self.key_name, alleged_key_name) {
            return None;
        }

        let mut out = Vec::from(payload_and_tag);
        match self.aead.open_in_place(&mut out, nonce, alleged_key_name) {
            Ok(plain) => {
                let plain_len = plain.len();
                out.truncate(plain_len);
                Some(out)
            }
            Err(_) => {
                out.zeroize();
                None
            }
        }
    }
}

impl Debug for AeadTicketer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadTicketer")
            .field("lifetime", &self.lifetime)
            .finish()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn ticketer_roundtrip_and_distinct_nonces() {
        let ticketer = Ticketer::new().unwrap();
        assert!(ticketer.enabled());
        assert_eq!(ticketer.lifetime(), TICKET_LIFETIME_SECS);

        let ct1 = ticketer.encrypt(b"session-ticket-payload").unwrap();
        let ct2 = ticketer.encrypt(b"session-ticket-payload").unwrap();
        assert_ne!(ct1, ct2, "fresh random nonce per ticket");

        assert_eq!(ticketer.decrypt(&ct1).unwrap(), b"session-ticket-payload");
        assert_eq!(ticketer.decrypt(&ct2).unwrap(), b"session-ticket-payload");

        // Empty payload also round-trips cleanly.
        let empty = ticketer.encrypt(b"").unwrap();
        assert_eq!(empty.len(), MIN_TICKET_LEN);
        assert_eq!(ticketer.decrypt(&empty).unwrap(), b"");
    }

    #[test]
    fn ticketer_rejects_wrong_key_name_tampering_truncation_and_overlength() {
        let key = [0x42u8; ChaCha20Poly1305::KEY_SIZE];
        let key_name = [0x24u8; KEY_NAME_LEN];

        let t = AeadTicketer {
            aead: ChaCha20Poly1305::new(&key).unwrap(),
            key_name,
            lifetime: TICKET_LIFETIME_SECS,
            maximum_ciphertext_len: AtomicUsize::new(0),
        };
        assert!(t.enabled());
        assert_eq!(t.lifetime(), TICKET_LIFETIME_SECS);
        assert_eq!(format!("{t:?}"), "AeadTicketer { lifetime: 43200 }");

        let cipher = t.encrypt(b"hello world").unwrap();
        assert_eq!(t.decrypt(&cipher).unwrap(), b"hello world");

        // Exercise maximum_ciphertext_len on a *valid* ticket (pre-encrypt and over-length).
        t.maximum_ciphertext_len.store(0, Ordering::SeqCst);
        assert_eq!(t.decrypt(&cipher), None);
        t.maximum_ciphertext_len
            .store(cipher.len() - 1, Ordering::SeqCst);
        assert_eq!(t.decrypt(&cipher), None);
        t.maximum_ciphertext_len
            .store(cipher.len(), Ordering::SeqCst);
        assert_eq!(t.decrypt(&cipher).unwrap(), b"hello world");

        // Monotonicity: encrypting a shorter ticket must not shrink maximum_ciphertext_len.
        let empty = t.encrypt(b"").unwrap();
        assert_eq!(t.decrypt(&empty).unwrap(), b"");
        assert_eq!(t.decrypt(&cipher).unwrap(), b"hello world");

        // Wrong key_name (both first and last byte of constant-time check)
        let mut wrong_first_name = cipher.clone();
        wrong_first_name[0] ^= 0x01;
        assert_eq!(t.decrypt(&wrong_first_name), None);

        let mut wrong_last_name = cipher.clone();
        wrong_last_name[KEY_NAME_LEN - 1] ^= 0x01;
        assert_eq!(t.decrypt(&wrong_last_name), None);

        // Verify key_name is bound as AEAD AAD even if ct_eq matches a modified key_name.
        let swapped = AeadTicketer {
            aead: ChaCha20Poly1305::new(&key).unwrap(),
            key_name: wrong_last_name[..KEY_NAME_LEN].try_into().unwrap(),
            lifetime: TICKET_LIFETIME_SECS,
            maximum_ciphertext_len: AtomicUsize::new(cipher.len()),
        };
        assert_eq!(swapped.decrypt(&wrong_last_name), None);

        // Tampered nonce
        let mut bad_nonce = cipher.clone();
        bad_nonce[KEY_NAME_LEN] ^= 0x80;
        assert_eq!(t.decrypt(&bad_nonce), None);

        // Tampered ciphertext body
        let mut bad_ct = cipher.clone();
        bad_ct[KEY_NAME_LEN + NONCE_LEN] ^= 0x40;
        assert_eq!(t.decrypt(&bad_ct), None);

        // Tampered tag
        let mut bad_tag = cipher.clone();
        *bad_tag.last_mut().unwrap() ^= 0x01;
        assert_eq!(t.decrypt(&bad_tag), None);

        // Truncated at every prefix length
        for len in 0..cipher.len() {
            assert_eq!(t.decrypt(&cipher[..len]), None);
        }

        // Cryptographically valid ticket 1 byte longer than t's maximum_ciphertext_len
        // must be rejected solely by the length cap, then accepted once t's cap grows.
        let peer_same_key = AeadTicketer {
            aead: ChaCha20Poly1305::new(&key).unwrap(),
            key_name,
            lifetime: TICKET_LIFETIME_SECS,
            maximum_ciphertext_len: AtomicUsize::new(0),
        };
        let valid_overlong = peer_same_key.encrypt(b"hello world!").unwrap();
        assert_eq!(valid_overlong.len(), cipher.len() + 1);
        assert_eq!(t.decrypt(&valid_overlong), None);
        let _ = t.encrypt(b"hello world!").unwrap();
        assert_eq!(t.decrypt(&valid_overlong).unwrap(), b"hello world!");

        // Different AEAD key with the SAME key_name must still fail AEAD authentication
        // (cannot rely only on key_name prefix rejection).
        let wrong_key_same_name = AeadTicketer {
            aead: ChaCha20Poly1305::new(&[0x99u8; ChaCha20Poly1305::KEY_SIZE]).unwrap(),
            key_name,
            lifetime: TICKET_LIFETIME_SECS,
            maximum_ciphertext_len: AtomicUsize::new(cipher.len()),
        };
        assert_eq!(wrong_key_same_name.decrypt(&cipher), None);

        // Distinct generated ticketer instance cannot decrypt
        let other = make_ticket_generator().unwrap();
        let _ = other.encrypt(b"hello world!").unwrap();
        assert_eq!(other.decrypt(&cipher), None);
    }
}
