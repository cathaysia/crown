use crate::{
    core::{Update, XofReader},
    hash::HashUser,
    utils::subtle::xor::xor_bytes,
};
use zeroize::Zeroize;

#[cfg(feature = "marshal")]
use crate::error::{CryptoError, CryptoResult};
#[cfg(feature = "marshal")]
use crate::hash::marshal_wire;
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;

use super::*;

/// Squeezing-phase reader for SHAKE128/256, cSHAKE, and KECCAK-KMAC XOFs.
///
/// Obtained by consuming an absorbing [`Shake`], [`Shake128`], [`Shake256`],
/// or cSHAKE hasher via
/// [`ExtendableOutput::finalize_xof`](crate::core::ExtendableOutput::finalize_xof).
/// Once in this state, additional input can no longer be absorbed at compile time.
#[derive(Clone)]
pub struct ShakeReader {
    a: [u8; 1600 / 8],
    n: usize,
    rate: usize,
}

impl core::fmt::Debug for ShakeReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShakeReader").finish_non_exhaustive()
    }
}

impl ShakeReader {
    fn permute(&mut self) {
        keccak_f1600(&mut self.a);
        self.n = 0;
    }
}

impl XofReader for ShakeReader {
    fn squeeze(&mut self, mut out: &mut [u8]) {
        // `SHA3_squeeze` copies whole blocks, permuting between them; it wants
        // a freshly permuted state, so drain first. The remaining partial block
        // is left to the loop below.
        #[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
        {
            if self.n == self.rate {
                self.permute();
            }
            if self.n == 0 {
                let blocks = out.len() / self.rate;
                if blocks > 0 {
                    super::asm::squeeze(&mut self.a, &mut out[..blocks * self.rate], self.rate);
                    out = &mut out[blocks * self.rate..];
                    self.n = self.rate;
                }
            }
        }

        while !out.is_empty() {
            if self.n == self.rate {
                self.permute();
            }

            let x = core::cmp::min(out.len(), self.rate - self.n);
            out[..x].copy_from_slice(&self.a[self.n..self.n + x]);
            self.n += x;
            out = &mut out[x..];
        }
    }
}

impl Drop for ShakeReader {
    fn drop(&mut self) {
        self.a.zeroize();
        self.n.zeroize();
        self.rate.zeroize();
    }
}

/// [Sha3] is a SHA-3 hash implementation.
#[derive(Clone)]
pub struct Sha3<const N: usize> {
    /// main state of the hash
    pub(super) a: [u8; 1600 / 8], // 200 bytes

    /// a[n:rate] is the remaining buffer space to XOR into before running the
    /// permutation.
    pub(super) n: usize,
    pub(super) rate: usize,

    /// dsbyte contains the "domain separation" bits and the first bit of
    /// the padding. Sections 6.1 and 6.2 of [1] separate the outputs of the
    /// SHA-3 and SHAKE functions by appending bitstrings to the message.
    /// Using a little-endian bit-ordering convention, these are "01" for SHA-3
    /// and "1111" for SHAKE, or 00000010b and 00001111b, respectively. Then the
    /// padding rule from section 5.1 is applied to pad the message to a multiple
    /// of the rate, which involves adding a "1" bit, zero or more "0" bits, and
    /// a final "1" bit. We merge the first "1" bit from the padding into dsbyte,
    /// giving 00000110b (0x06) and 00011111b (0x1f).
    /// [1] <http://csrc.nist.gov/publications/drafts/fips-202/fips_202_draft.pdf>
    ///     "Draft FIPS 202: SHA-3 Standard: Permutation-Based Hash and
    ///      Extendable-Output Functions (May 2014)"
    pub(super) dsbyte: u8,
}

impl<const N: usize> core::fmt::Debug for Sha3<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha3").finish_non_exhaustive()
    }
}

impl<const N: usize> Drop for Sha3<N> {
    fn drop(&mut self) {
        self.a.zeroize();
        self.n.zeroize();
        self.rate.zeroize();
        self.dsbyte.zeroize();
    }
}

impl<const N: usize> Sha3<N> {
    /// permute applies the KeccakF-1600 permutation.
    fn permute(&mut self) {
        keccak_f1600(&mut self.a);
        self.n = 0;
    }

    /// Append domain separation bits in `dsbyte`, apply the multi-bitrate
    /// `10*1` padding rule, permute once, and transition to [`ShakeReader`].
    pub(crate) fn into_reader(mut self) -> ShakeReader {
        self.a[self.n] ^= self.dsbyte;
        self.a[self.rate - 1] ^= 0x80;
        self.permute();
        ShakeReader {
            a: self.a,
            n: self.n,
            rate: self.rate,
        }
    }
}

impl<const N: usize> Update for Sha3<N> {
    fn update(&mut self, mut p: &[u8]) {
        // `SHA3_absorb` needs a block-aligned state and whole blocks; it fuses
        // the block XORs with the permutation and hands back the remainder.
        #[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
        if self.n == 0 && p.len() >= self.rate {
            let left = super::asm::absorb(&mut self.a, p, self.rate);
            p = &p[p.len() - left..];
        }

        while !p.is_empty() {
            let x = xor_bytes(&mut self.a[self.n..self.rate], p);
            self.n += x;
            p = &p[x..];

            // If the sponge is full, apply the permutation.
            if self.n == self.rate {
                self.permute();
            }
        }
    }
}

impl<const N: usize> HashUser for Sha3<N> {
    /// BlockSize returns the rate of sponge underlying this hash function.
    fn block_size(&self) -> usize {
        self.rate
    }

    /// Size returns the output size of the hash function in bytes.
    fn size(&self) -> usize {
        N
    }

    /// Reset resets the Digest to its initial state.
    fn reset(&mut self) {
        // Zeroize the permutation's sponge state.
        self.a.zeroize();
        self.n = 0;
    }
}

impl<const N: usize> crate::hash::Hash<N> for Sha3<N> {
    /// Compute the digest without mutating the absorbing state.
    fn sum(&mut self) -> [u8; N] {
        self.clone().into_reader().squeeze_array()
    }

    fn finalize(self) -> [u8; N] {
        self.into_reader().squeeze_array()
    }
}

// Constants for marshaling
#[cfg(feature = "marshal")]
const MAGIC_SHA3: &[u8] = b"sha\x08";
#[cfg(feature = "marshal")]
const MAGIC_SHAKE: &[u8] = b"sha\x09";
#[cfg(feature = "marshal")]
const MAGIC_CSHAKE: &[u8] = b"sha\x0a";
#[cfg(feature = "marshal")]
const MAGIC_KECCAK: &[u8] = b"sha\x0b";
// magic || rate || main state || n || sponge direction (0 = absorbing)
#[cfg(feature = "marshal")]
pub(crate) const MARSHALED_SIZE: usize = 4 + 1 + 200 + 1 + 1;

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl<const N: usize> Marshalable for Sha3<N> {
    fn marshal_size(&self) -> usize {
        MARSHALED_SIZE
    }

    fn marshal_into(&self, b: &mut [u8]) -> CryptoResult<usize> {
        let magic = match self.dsbyte {
            DSBYTE_SHA3 => MAGIC_SHA3,
            DSBYTE_SHAKE => MAGIC_SHAKE,
            DSBYTE_CSHAKE => MAGIC_CSHAKE,
            DSBYTE_KECCAK => MAGIC_KECCAK,
            _ => panic!("unknown dsbyte"),
        };
        let mut w = marshal_wire::Writer::new(b, MARSHALED_SIZE)?;
        w.put_slice(magic);
        // rate is at most 168, and n is at most rate.
        w.put_u8(self.rate as u8);
        w.put_slice(&self.a);
        w.put_u8(self.n as u8);
        w.put_u8(0);
        Ok(w.finish())
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        if b.len() != MARSHALED_SIZE {
            return Err(CryptoError::InvalidHashState);
        }

        let magic = &b[..MAGIC_SHA3.len()];
        let b = &b[MAGIC_SHA3.len()..];

        let valid = match magic {
            MAGIC_SHA3 => self.dsbyte == DSBYTE_SHA3,
            MAGIC_SHAKE => self.dsbyte == DSBYTE_SHAKE,
            MAGIC_CSHAKE => self.dsbyte == DSBYTE_CSHAKE,
            MAGIC_KECCAK => self.dsbyte == DSBYTE_KECCAK,
            _ => false,
        };

        if !valid {
            return Err(CryptoError::InvalidHashIdentifier);
        }

        let rate = b[0] as usize;
        let b = &b[1..];
        if rate != self.rate {
            return Err(CryptoError::InvalidHashState);
        }

        let n = b[1600 / 8] as usize;
        let dir = b[1600 / 8 + 1];
        if n >= self.rate || dir != 0 {
            return Err(CryptoError::InvalidHashState);
        }
        self.a.copy_from_slice(&b[..1600 / 8]);
        self.n = n;
        Ok(())
    }
}
