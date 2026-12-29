#[cfg(test)]
mod tests;

use crate::{
    aead::ocb3::Ocb3Marker,
    block::{BlockCipher, BlockCipherMarker},
    error::{CryptoError, CryptoResult},
};

const LTC_IDEA_ROUNDS: usize = 8;
const LTC_IDEA_KEYLEN: usize = 6 * LTC_IDEA_ROUNDS + 4;

macro_rules! LOW16 {
    ($x:expr) => {
        $x & 0xffff
    };
}

macro_rules! HIGH16 {
    ($x:expr) => {
        $x >> 16
    };
}

macro_rules! MUL {
    ($a:expr, $b:expr) => {{
        let mut p = LOW16!($a) as u32 * $b as u32;
        if p != 0 {
            p = LOW16!(p).wrapping_sub(HIGH16!(p));
            $a = (p as u16).wrapping_sub(HIGH16!(p) as u16);
        } else {
            $a = 1u16.wrapping_sub($a).wrapping_sub($b);
        }
    }};
}

/// IDEA 64-bit block cipher keyed with a 128-bit (16-byte) key.
pub struct Idea {
    ek: [u16; 52],
    dk: [u16; 52],
}

impl core::fmt::Debug for Idea {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Idea").finish_non_exhaustive()
    }
}

impl Drop for Idea {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ek.zeroize();
        self.dk.zeroize();
    }
}

impl BlockCipherMarker for Idea {}
impl Ocb3Marker for Idea {}

fn s_mul_inv(x: u16) -> u16 {
    let mut y = x;
    for _ in 0..16 {
        MUL!(y, LOW16!(y));
        MUL!(y, x);
    }
    LOW16!(y)
}

fn s_add_inv(x: u16) -> u16 {
    LOW16!(0u16.wrapping_sub(x))
}

impl Idea {
    /// Creates a new [`Idea`] cipher from a 16-byte key.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        if key.len() != 16 {
            return Err(CryptoError::InvalidKeySize {
                expected: "16",
                actual: key.len(),
            });
        }
        let mut skey = Idea {
            ek: [0; 52],
            dk: [0; 52],
        };
        skey.init(key)?;
        Ok(skey)
    }

    fn init(&mut self, key: &[u8]) -> CryptoResult<()> {
        let e_key = &mut self.ek;
        let d_key = &mut self.dk;

        (0..8).for_each(|i| {
            e_key[i] = u16::from_be_bytes(key[i * 2..i * 2 + 2].try_into().unwrap());
        });
        for i in 8..(LTC_IDEA_KEYLEN as isize) {
            let j = (i - i % 8) - 8;
            e_key[i as usize] = LOW16!(
                (e_key[(j + (i + 1) % 8) as usize] << 9) | (e_key[(j + (i + 2) % 8) as usize] >> 7)
            );
        }

        for i in 0..LTC_IDEA_ROUNDS {
            d_key[i * 6] = s_mul_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6]);
            d_key[i * 6 + 1] =
                s_add_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6 + 1 + (if i > 0 { 1 } else { 0 })]);
            d_key[i * 6 + 2] =
                s_add_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6 + 2 - (if i > 0 { 1 } else { 0 })]);
            d_key[i * 6 + 3] = s_mul_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6 + 3]);
            d_key[i * 6 + 4] = e_key[(LTC_IDEA_ROUNDS - 1 - i) * 6 + 4];
            d_key[i * 6 + 5] = e_key[(LTC_IDEA_ROUNDS - 1 - i) * 6 + 5];
        }
        let i = LTC_IDEA_ROUNDS;
        d_key[i * 6] = s_mul_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6]);
        d_key[i * 6 + 1] = s_add_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6 + 1]);
        d_key[i * 6 + 2] = s_add_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6 + 2]);
        d_key[i * 6 + 3] = s_mul_inv(e_key[(LTC_IDEA_ROUNDS - i) * 6 + 3]);
        Ok(())
    }

    fn process_block(m_key: &[u16], inout: &mut [u8]) -> CryptoResult<()> {
        let mut t0;
        let mut t1;

        let mut x0 = u16::from_be_bytes(inout[0..2].try_into().unwrap());
        let mut x1 = u16::from_be_bytes(inout[2..4].try_into().unwrap());
        let mut x2 = u16::from_be_bytes(inout[4..6].try_into().unwrap());
        let mut x3 = u16::from_be_bytes(inout[6..8].try_into().unwrap());

        for i in 0..LTC_IDEA_ROUNDS {
            MUL!(x0, m_key[i * 6]);
            x1 = x1.wrapping_add(m_key[i * 6 + 1]);
            x2 = x2.wrapping_add(m_key[i * 6 + 2]);
            MUL!(x3, m_key[i * 6 + 3]);
            t0 = x0 ^ x2;
            MUL!(t0, m_key[i * 6 + 4]);
            t1 = t0.wrapping_add(x1 ^ x3);
            MUL!(t1, m_key[i * 6 + 5]);
            t0 = t0.wrapping_add(t1);
            x0 ^= t1;
            x3 ^= t0;
            t0 ^= x1;
            x1 = x2 ^ t1;
            x2 = t0;
        }

        MUL!(x0, m_key[LTC_IDEA_ROUNDS * 6]);
        x2 = x2.wrapping_add(m_key[LTC_IDEA_ROUNDS * 6 + 1]);
        x1 = x1.wrapping_add(m_key[LTC_IDEA_ROUNDS * 6 + 2]);
        MUL!(x3, m_key[LTC_IDEA_ROUNDS * 6 + 3]);

        inout[0..2].copy_from_slice(&x0.to_be_bytes());
        inout[2..4].copy_from_slice(&x2.to_be_bytes());
        inout[4..6].copy_from_slice(&x1.to_be_bytes());
        inout[6..8].copy_from_slice(&x3.to_be_bytes());

        Ok(())
    }
}

impl BlockCipher for Idea {
    fn block_size(&self) -> usize {
        8
    }

    fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != self.block_size() {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        Self::process_block(&self.ek, inout)
    }

    fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != self.block_size() {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        Self::process_block(&self.dk, inout)
    }
}
