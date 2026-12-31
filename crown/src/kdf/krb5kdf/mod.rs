//! Kerberos V5 key derivation (RFC 3961 section 5.1 "simple key
//! derivation"), ported from OpenSSL
//! `providers/implementations/kdfs/krb5kdf.c`.
//!
//! DK(Key, Constant) = random-to-key(K-truncate(E(Key, n-fold(Constant))))
//!
//! The n-folded constant is encrypted block by block with a fresh cipher
//! each block, the ciphertext of one block becoming the plaintext of the
//! next. For DES3 the output additionally passes through the RFC 3961
//! random-to-key parity fixup.

#[cfg(test)]
mod tests;

use crate::block::BlockCipher;
use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::constant_time_eq;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Derive `key_len` bytes (normally the cipher's key size) from an already
/// keyed cipher and the derivation constant.
pub fn derive<C: BlockCipher>(
    cipher: &C,
    key_len: usize,
    constant: &[u8],
) -> CryptoResult<Vec<u8>> {
    if key_len == 0 {
        return Err(CryptoError::InvalidLength);
    }
    let block_size = cipher.block_size();
    if constant.is_empty() || constant.len() > block_size {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidLength,
        ));
    }

    let mut block = Zeroizing::new(alloc::vec![0u8; block_size]);
    n_fold(&mut block, constant);

    let mut out = Zeroizing::new(Vec::with_capacity(key_len));
    loop {
        cipher.encrypt_block(&mut block)?;
        let take = core::cmp::min(block_size, key_len - out.len());
        out.extend_from_slice(&block[..take]);
        if out.len() == key_len {
            break;
        }
    }
    Ok(core::mem::take(&mut *out))
}

/// DES3 special case (RFC 3961 6.3.1): derive 24 bytes and fix up the parity
/// bits, failing if the result degrades to single DES.
pub fn derive_des3<C: BlockCipher>(cipher: &C, constant: &[u8]) -> CryptoResult<Vec<u8>> {
    let mut key = Zeroizing::new(derive(cipher, 24, constant)?);
    fixup_des3_key(&mut key)?;
    Ok(core::mem::take(&mut *key))
}

/// DES3 "raw" derivation: 21 bytes without the parity fixup (the input to
/// the string-to-key function).
pub fn derive_des3_raw<C: BlockCipher>(cipher: &C, constant: &[u8]) -> CryptoResult<Vec<u8>> {
    derive(cipher, 21, constant)
}

/// Set odd parity on each DES key block and reject degenerate keys
/// (mirrors `fixup_des3_key`).
fn fixup_des3_key(key: &mut [u8]) -> CryptoResult<()> {
    let mut cblock = Zeroizing::new([0u8; 8]);
    let mut packed = 0u8;
    for i in (0..3).rev() {
        // Expand the 7 raw bytes at i*7 into a parity-adjusted DES block.
        cblock[..7].copy_from_slice(&key[i * 7..i * 7 + 7]);
        packed = 0;
        for j in 0..7 {
            packed |= (cblock[j] & 1) << (j + 1);
        }
        cblock[7] = packed;
        for b in cblock.iter_mut() {
            // DES_set_odd_parity: make the number of one bits odd.
            if b.count_ones() % 2 == 0 {
                *b ^= 0x01;
            }
        }
        key[i * 8..i * 8 + 8].copy_from_slice(&*cblock);
    }
    packed.zeroize();
    if constant_time_eq(&key[0..8], &key[8..16]) || constant_time_eq(&key[8..16], &key[16..24]) {
        return Err(CryptoError::InvalidKey(crate::error::KeyError::WeakKey));
    }
    Ok(())
}

/// N-fold as specified by RFC 3961 section 5.1 (mirrors `n_fold`).
fn n_fold(block: &mut [u8], constant: &[u8]) {
    let blocksize = block.len();
    if constant.len() == blocksize {
        block.copy_from_slice(constant);
        return;
    }

    // LCM(blocksize, constant.len()) via the GCD.
    let (mut gcd, mut rem) = (blocksize, constant.len());
    while rem != 0 {
        let tmp = gcd % rem;
        gcd = rem;
        rem = tmp;
    }
    let lcm = blocksize * constant.len() / gcd;

    block.fill(0);

    // Spread the rotated constant bytes, adding with ones'-complement
    // carries from the last position to the first.
    //
    // RFC 3961 §5.1 / OpenSSL `n_fold`: `rbyte = l - rotbits/8` is signed.
    // For a 1-byte constant, `rotbits/8` exceeds `l` and the index is
    // negative; both `rbyte` and `rbyte - 1` then wrap modulo
    // `constant.len()`. A zero bit-shift consumes only `constant[rbyte]`
    // (the previous byte is shifted out of the low 8 bits). Subtracting in
    // `usize` underflows on those short constants.
    let k = constant.len();
    let mut carry = 0u32;
    for l in (0..lcm).rev() {
        let b = l % blocksize;
        let rotbits = 13 * (l / k);
        let rbyte = l as isize - (rotbits / 8) as isize;
        let rshift = (rotbits & 0x07) as u32;
        let idx = rbyte.rem_euclid(k as isize) as usize;
        let v = if rshift == 0 {
            constant[idx] as u32
        } else {
            let prev = (rbyte - 1).rem_euclid(k as isize) as usize;
            ((constant[prev] as u32) << (8 - rshift) | (constant[idx] as u32) >> rshift) & 0xff
        };
        let sum = v + carry + block[b] as u32;
        block[b] = sum as u8;
        carry = sum >> 8;
    }

    let mut b = blocksize;
    while carry != 0 && b > 0 {
        b -= 1;
        carry += block[b] as u32;
        block[b] = carry as u8;
        carry >>= 8;
    }
}
