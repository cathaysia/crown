#[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
pub(crate) mod asm;

pub mod generic;

mod noasm;
pub use noasm::*;

use crate::aead::{Aead, AeadUser};
use crate::block::aes::Aes;
use crate::block::BlockCipher;
use crate::error::{CryptoError, CryptoResult};
use crate::utils::copy;
use zeroize::Zeroize;

// GCM represents a Galois Counter Mode with a specific key.
pub struct Gcm<const NONCE_SIZE: usize = 12, const TAG_SIZE: usize = 16> {
    cipher: Aes,
}

// Constants
pub const GCM_BLOCK_SIZE: usize = 16;
pub const GCM_TAG_SIZE: usize = 16;
pub const GCM_MINIMUM_TAG_SIZE: usize = 12; // NIST SP 800-38D recommends tags with 12 or more bytes.
/// NIST SP 800-38D §5.2.1.1 maximum plaintext/ciphertext length: (2^32 - 2) * 16 bytes.
const GCM_MAX_PLAINTEXT_LEN: u64 = ((1u64 << 32) - 2) * GCM_BLOCK_SIZE as u64;

impl<const NONCE_SIZE: usize, const TAG_SIZE: usize> Gcm<NONCE_SIZE, TAG_SIZE> {
    const _NONCE_ASSERT: () = assert!(NONCE_SIZE != 0);
    const _TAG_ASSERT: () = assert!(TAG_SIZE >= GCM_MINIMUM_TAG_SIZE);

    pub fn from_key(key: &[u8]) -> CryptoResult<Self> {
        Self::new(Aes::new(key)?)
    }

    pub fn new(cipher: Aes) -> CryptoResult<Self> {
        if NONCE_SIZE == 0 {
            return Err(CryptoError::InvalidNonceSize {
                expected: ">= 1",
                actual: 0,
            });
        }
        if !(GCM_MINIMUM_TAG_SIZE..=GCM_BLOCK_SIZE).contains(&TAG_SIZE) {
            return Err(CryptoError::InvalidTagSize {
                expected: "12..=16",
                actual: TAG_SIZE,
            });
        }
        if cipher.block_size() != GCM_BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(cipher.block_size()));
        }

        Ok(Gcm { cipher })
    }

    fn seal_after_indicator(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> CryptoResult<[u8; GCM_TAG_SIZE]> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "configured nonce size",
                actual: nonce.len(),
            });
        }

        let Ok(len) = u64::try_from(inout.len()) else {
            return Err(CryptoError::MessageTooLarge);
        };
        if len > GCM_MAX_PLAINTEXT_LEN {
            return Err(CryptoError::MessageTooLarge);
        }

        // Call the seal implementation
        Ok(seal(inout, self, nonce, aad))
    }
}

impl<const NONCE_SIZE: usize, const TAG_SIZE: usize> AeadUser for Gcm<NONCE_SIZE, TAG_SIZE> {
    fn nonce_size(&self) -> usize {
        NONCE_SIZE
    }

    fn tag_size(&self) -> usize {
        TAG_SIZE
    }
}

impl<const NONCE_SIZE: usize, const TAG_SIZE: usize> Aead<TAG_SIZE> for Gcm<NONCE_SIZE, TAG_SIZE> {
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> CryptoResult<[u8; TAG_SIZE]> {
        let tag = self.seal_after_indicator(inout, nonce, aad)?;
        let mut tag2 = [0u8; TAG_SIZE];
        copy(&mut tag2, &tag);
        Ok(tag2)
    }

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> CryptoResult<()> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "configured nonce size",
                actual: nonce.len(),
            });
        }

        if tag.len() != TAG_SIZE {
            return Err(CryptoError::InvalidTagSize {
                expected: "configured tag size",
                actual: tag.len(),
            });
        }

        let Ok(len) = u64::try_from(inout.len()) else {
            return Err(CryptoError::AuthenticationFailed);
        };
        if len > GCM_MAX_PLAINTEXT_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }

        match open::<NONCE_SIZE, TAG_SIZE>(inout, self, nonce, aad, tag) {
            Ok(()) => Ok(()),
            Err(err) => {
                // We sometimes decrypt and authenticate concurrently, so we overwrite
                // dst in the event of a tag mismatch. To be consistent across platforms
                // and to avoid releasing unauthenticated plaintext, we scrub the buffer
                // in the event of an error using volatile zeroization.
                inout.zeroize();
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_plaintext_len_matches_sp800_38d() {
        assert_eq!(GCM_MAX_PLAINTEXT_LEN, (1u64 << 36) - 32);
    }

    #[test]
    fn rejects_invalid_nonce_and_tag_sizes() {
        let gcm = Gcm::<12, 16>::new(Aes::new(&[0u8; 16]).unwrap()).unwrap();
        let nonce = [0u8; 12];
        let mut buf = *b"hello aes-gcm!";
        let tag = gcm
            .seal_in_place_separate_tag(&mut buf, &nonce, &[])
            .unwrap();

        // Wrong nonce sizes emit clear descriptions (never literal "N").
        let bad_seal = gcm.seal_in_place_separate_tag(&mut buf, &[0u8; 11], &[]);
        assert_eq!(
            bad_seal,
            Err(CryptoError::InvalidNonceSize {
                expected: "configured nonce size",
                actual: 11,
            })
        );
        let bad_open_nonce = gcm.open_in_place_separate_tag(&mut buf, &tag, &[0u8; 13], &[]);
        assert_eq!(
            bad_open_nonce,
            Err(CryptoError::InvalidNonceSize {
                expected: "configured nonce size",
                actual: 13,
            })
        );

        // Short tag rejected cleanly.
        assert_eq!(
            gcm.open_in_place_separate_tag(&mut buf, &tag[..15], &nonce, &[]),
            Err(CryptoError::InvalidTagSize {
                expected: "configured tag size",
                actual: 15,
            })
        );

        // Overlong tag rejected cleanly instead of silently ignoring trailing bytes.
        let mut overlong_tag = [0u8; 17];
        overlong_tag[..16].copy_from_slice(&tag);
        assert_eq!(
            gcm.open_in_place_separate_tag(&mut buf, &overlong_tag, &nonce, &[]),
            Err(CryptoError::InvalidTagSize {
                expected: "configured tag size",
                actual: 17,
            })
        );

        // Valid open still succeeds.
        gcm.open_in_place_separate_tag(&mut buf, &tag, &nonce, &[])
            .unwrap();
        assert_eq!(&buf, b"hello aes-gcm!");
    }

    #[test]
    fn open_in_place_rejects_short_buffer_and_wipes_on_tamper() {
        let gcm = Gcm::<12, 16>::new(Aes::new(&[0u8; 16]).unwrap()).unwrap();
        let nonce = [0u8; 12];
        for len in 0..16 {
            let mut buf = [0u8; 16];
            assert_eq!(
                gcm.open_in_place(&mut buf[..len], &nonce, &[]),
                Err(CryptoError::AuthenticationFailed)
            );
        }

        // Verify both short and stitched-threshold (600B) tampered tags fail and wipe `inout`.
        for len in [23usize, 600usize] {
            let mut plaintext_buf = [0u8; 600];
            for (i, b) in plaintext_buf[..len].iter_mut().enumerate() {
                *b = (i * 17 + 3) as u8;
            }
            let plaintext = &plaintext_buf[..len];

            let mut sealed_buf = [0u8; 616];
            sealed_buf[..len].copy_from_slice(plaintext);
            let tag = gcm
                .seal_in_place_separate_tag(&mut sealed_buf[..len], &nonce, b"aad")
                .unwrap();
            sealed_buf[len..len + 16].copy_from_slice(&tag);
            let sealed = &mut sealed_buf[..len + 16];

            let mut tampered_buf = [0u8; 616];
            tampered_buf[..len + 16].copy_from_slice(sealed);
            tampered_buf[len] ^= 0x01;
            assert_eq!(
                gcm.open_in_place(&mut tampered_buf[..len + 16], &nonce, b"aad"),
                Err(CryptoError::AuthenticationFailed)
            );
            assert!(
                tampered_buf[..len].iter().all(|&b| b == 0),
                "tampered decrypt must zero-wipe payload (len={len})"
            );

            let recovered = gcm.open_in_place(sealed, &nonce, b"aad").unwrap();
            assert_eq!(recovered, plaintext);
        }
    }
}
