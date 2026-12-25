use crate::core::CoreWrite;
use crate::error::CryptoResult;
use crate::hash::blake2b::{Blake2bVariable, SIZE as BLAKE2B_SIZE};
use crate::hash::{HashUser, HashVariable};
use crate::utils::copy;
use zeroize::Zeroizing;

use super::ResetOnDrop;

/// blake2b_hash computes an arbitrary long hash value of input
/// and writes the hash to output.
pub fn blake2b_hash(mut out: &mut [u8], input: &[u8]) -> CryptoResult<()> {
    let out_len = out.len();
    let hash_len = out_len.min(BLAKE2B_SIZE);

    // Create blake2b hasher based on output length
    let mut hasher = ResetOnDrop(Blake2bVariable::new(None, hash_len)?);

    // Write output length as little-endian u32 to buffer
    let mut buffer = Zeroizing::new([0u8; BLAKE2B_SIZE]);
    let out_len_bytes = (out_len as u32).to_le_bytes();
    buffer[..4].copy_from_slice(&out_len_bytes);

    // Hash the length prefix and input
    hasher
        .0
        .write_all(&buffer[..4])
        .map_err(|_| crate::error::CryptoError::InvalidParameterStr("write failed"))?;
    hasher
        .0
        .write_all(input)
        .map_err(|_| crate::error::CryptoError::InvalidParameterStr("write failed"))?;

    // If output fits in one blake2b hash, we're done
    if out_len <= BLAKE2B_SIZE {
        let hash = Zeroizing::new(hasher.0.sum_vec());
        out.copy_from_slice(&hash[..out_len]);
        return Ok(());
    }

    hasher.0.sum(&mut *buffer);
    hasher.0.reset();
    copy(out, &buffer[..32]);

    out = &mut out[32..];

    // Continue hashing for remaining output
    while out.len() > BLAKE2B_SIZE {
        hasher
            .0
            .write_all(&*buffer)
            .map_err(|_| crate::error::CryptoError::InvalidParameterStr("write failed"))?;
        hasher.0.sum(&mut *buffer);
        copy(out, &buffer[..32]);
        out = &mut out[32..];
        hasher.0.reset();
    }

    // Handle final partial block if needed
    if !out_len.is_multiple_of(BLAKE2B_SIZE) {
        let r = out_len.div_ceil(32) - 2; // ⌈τ /32⌉-2
        let final_size = out_len - 32 * r;
        hasher = ResetOnDrop(Blake2bVariable::new(None, final_size)?);
    }

    hasher
        .0
        .write_all(&*buffer)
        .map_err(|_| crate::error::CryptoError::InvalidParameterStr("write failed"))?;
    hasher.0.sum(out);

    Ok(())
}
