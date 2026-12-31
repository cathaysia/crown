//! Module argon2 implements the key derivation function Argon2 (RFC 9106).
//! Argon2 was selected as the winner of the Password Hashing Competition and can
//! be used to derive cryptographic keys from passwords.
//!
//! For a detailed specification of Argon2 see [^1].
//!
//! If you aren't sure which function you need, use Argon2id ([`id_key`]) and
//! the parameter recommendations for your scenario.
//!
//! # Argon2i
//!
//! Argon2i (implemented by [`key`]) is the side-channel resistant version of Argon2.
//! It uses data-independent memory access, which is preferred for password
//! hashing and password-based key derivation. Argon2i requires more passes over
//! memory than Argon2id to protect from trade-off attacks. The recommended
//! parameters (taken from [^2]) for non-interactive operations are `time = 3` and to
//! use the maximum available memory.
//!
//! # Argon2id
//!
//! Argon2id (implemented by [`id_key`]) is a hybrid version of Argon2 combining
//! Argon2i and Argon2d. It uses data-independent memory access for the first
//! half of the first iteration over the memory and data-dependent memory access
//! for the rest. Argon2id is side-channel resistant and provides better brute-
//! force cost savings due to time-memory tradeoffs than Argon2i. The recommended
//! parameters for non-interactive operations (taken from [^2]) are `time = 1` and to
//! use the maximum available memory.
//!
//! [^1]: <https://www.rfc-editor.org/rfc/rfc9106.html>
//! [^2]: <https://www.rfc-editor.org/rfc/rfc9106.html#section-4>

mod blake2_hash;
mod blamka_generic;

#[cfg(test)]
mod tests;

mod noasm;
use noasm::*;

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::blake2b::SIZE as BLAKE2B_SIZE;
use crate::hash::{DynHash, HashUser};
use crate::utils::subtle::constant_time_eq;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use blake2_hash::blake2b_hash;

// The Argon2 version implemented by this module.
const VERSION: u32 = 0x13;

/// Hard upper bound on Argon2 memory cost (4 GiB in KiB) to prevent untrusted
/// parameter DoS / multi-terabyte allocation attempts.
const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;

/// Argon2 variant selector (RFC 9106).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub enum ArgonMode {
    /// Data-dependent Argon2d (maximizes GPU resistance; not constant-time with respect to inputs).
    ARGON2D = 0,
    /// Data-independent Argon2i (side-channel resistant).
    ARGON2I = 1,
    /// Hybrid Argon2id (recommended by RFC 9106 for password hashing and key derivation).
    ARGON2ID = 2,
}

const BLOCK_LENGTH: usize = 128;
const SYNC_POINTS: u32 = 4;

type Block = [u64; BLOCK_LENGTH];

pub(super) struct ResetOnDrop<H: HashUser>(pub(super) H);

impl<H: HashUser> Drop for ResetOnDrop<H> {
    fn drop(&mut self) {
        self.0.reset();
        core::hint::black_box(&self.0);
    }
}

struct Argon2Memory {
    blocks: Vec<Block>,
}

impl Argon2Memory {
    fn try_new(num_blocks: usize) -> CryptoResult<Self> {
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(num_blocks).map_err(|_| {
            CryptoError::InvalidParameter(crate::error::ParameterError::Other(
                "argon2: memory allocation failed",
            ))
        })?;
        blocks.resize(num_blocks, [0u64; BLOCK_LENGTH]);
        Ok(Self { blocks })
    }

    fn as_slice(&self) -> &[Block] {
        &self.blocks
    }

    fn as_mut_slice(&mut self) -> &mut [Block] {
        &mut self.blocks
    }
}

impl Zeroize for Argon2Memory {
    fn zeroize(&mut self) {
        for block in &mut self.blocks {
            block.zeroize();
        }
    }
}

impl Drop for Argon2Memory {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Derives a key of `key_len` bytes using Argon2i ([`ArgonMode::ARGON2I`]).
///
/// The CPU cost (`time`), memory cost (`memory`, in KiB), and parallelism
/// degree (`threads`) must all be greater than zero.
///
/// ```rust
/// use crown::password::argon2;
///
/// let salt = b"random-16-byte-s";
/// let dk = argon2::key(b"some password", salt, 1, 64, 1, 32).unwrap();
/// assert_eq!(dk.len(), 32);
/// ```
pub fn key(
    password: &[u8],
    salt: &[u8],
    time: u32,
    memory: u32,
    threads: u8,
    key_len: u32,
) -> CryptoResult<Vec<u8>> {
    derive_key(
        ArgonMode::ARGON2I,
        password,
        salt,
        &[],
        &[],
        time,
        memory,
        threads,
        key_len,
    )
}

/// Verifies `password` against an `expected` Argon2i derived key in constant time.
pub fn verify(
    password: &[u8],
    salt: &[u8],
    time: u32,
    memory: u32,
    threads: u8,
    expected: &[u8],
) -> CryptoResult<()> {
    if expected.is_empty() {
        return Err(CryptoError::InvalidLength);
    }
    let key_len = u32::try_from(expected.len()).map_err(|_| CryptoError::InvalidLength)?;
    let derived = Zeroizing::new(key(password, salt, time, memory, threads, key_len)?);
    if constant_time_eq(&derived, expected) {
        Ok(())
    } else {
        Err(CryptoError::MismatchedHashAndPassword)
    }
}

/// Derives a key of `key_len` bytes using Argon2id ([`ArgonMode::ARGON2ID`]).
///
/// The CPU cost (`time`), memory cost (`memory`, in KiB), and parallelism
/// degree (`threads`) must all be greater than zero.
///
/// ```rust
/// use crown::password::argon2;
///
/// let salt = b"random-16-byte-s";
/// let dk = argon2::id_key(b"some password", salt, 1, 64, 1, 32).unwrap();
/// assert_eq!(dk.len(), 32);
/// ```
pub fn id_key(
    password: &[u8],
    salt: &[u8],
    time: u32,
    memory: u32,
    threads: u8,
    key_len: u32,
) -> CryptoResult<Vec<u8>> {
    derive_key(
        ArgonMode::ARGON2ID,
        password,
        salt,
        &[],
        &[],
        time,
        memory,
        threads,
        key_len,
    )
}

/// Derives a key using the selected [`ArgonMode`], including [`ArgonMode::ARGON2D`].
///
/// `key` and `id_key` are thin wrappers around this function for Argon2i and Argon2id.
pub fn key_with_mode(
    mode: ArgonMode,
    password: &[u8],
    salt: &[u8],
    time: u32,
    memory: u32,
    threads: u8,
    key_len: u32,
) -> CryptoResult<Vec<u8>> {
    derive_key(
        mode,
        password,
        salt,
        &[],
        &[],
        time,
        memory,
        threads,
        key_len,
    )
}

/// Verifies `password` against an `expected` derived key for `mode` in constant time.
pub fn verify_with_mode(
    mode: ArgonMode,
    password: &[u8],
    salt: &[u8],
    time: u32,
    memory: u32,
    threads: u8,
    expected: &[u8],
) -> CryptoResult<()> {
    if expected.is_empty() {
        return Err(CryptoError::InvalidLength);
    }
    let key_len = u32::try_from(expected.len()).map_err(|_| CryptoError::InvalidLength)?;
    let derived = Zeroizing::new(key_with_mode(
        mode, password, salt, time, memory, threads, key_len,
    )?);
    if constant_time_eq(&derived, expected) {
        Ok(())
    } else {
        Err(CryptoError::MismatchedHashAndPassword)
    }
}

/// Verifies `password` against an `expected` Argon2id derived key in constant time.
pub fn id_verify(
    password: &[u8],
    salt: &[u8],
    time: u32,
    memory: u32,
    threads: u8,
    expected: &[u8],
) -> CryptoResult<()> {
    if expected.is_empty() {
        return Err(CryptoError::InvalidLength);
    }
    let key_len = u32::try_from(expected.len()).map_err(|_| CryptoError::InvalidLength)?;
    let derived = Zeroizing::new(id_key(password, salt, time, memory, threads, key_len)?);
    if constant_time_eq(&derived, expected) {
        Ok(())
    } else {
        Err(CryptoError::MismatchedHashAndPassword)
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_key(
    mode: ArgonMode,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    data: &[u8],
    time: u32,
    memory: u32,
    threads: u8,
    key_len: u32,
) -> CryptoResult<Vec<u8>> {
    if time < 1 {
        return Err(CryptoError::InvalidRound(time as usize));
    }
    if threads < 1 {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidCost,
        ));
    }
    if memory == 0 {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidCost,
        ));
    }
    if memory > MAX_MEMORY_KIB {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidCost,
        ));
    }
    if key_len == 0 {
        return Err(CryptoError::InvalidLength);
    }

    let mut h0 = init_hash(
        password,
        salt,
        secret,
        data,
        time,
        memory,
        threads as u32,
        key_len,
        mode,
    )?;

    let memory = memory / (SYNC_POINTS * threads as u32) * (SYNC_POINTS * threads as u32);
    let memory = if memory < 2 * SYNC_POINTS * threads as u32 {
        2 * SYNC_POINTS * threads as u32
    } else {
        memory
    };

    let mut blocks = init_blocks(&mut h0, memory, threads as u32)?;
    process_blocks(blocks.as_mut_slice(), time, memory, threads as u32, mode)?;
    extract_key(blocks.as_slice(), memory, threads as u32, key_len)
}

#[allow(clippy::too_many_arguments)]
fn init_hash(
    password: &[u8],
    salt: &[u8],
    key: &[u8],
    data: &[u8],
    time: u32,
    memory: u32,
    threads: u32,
    key_len: u32,
    mode: ArgonMode,
) -> CryptoResult<Zeroizing<[u8; BLAKE2B_SIZE + 8]>> {
    let mut h0 = Zeroizing::new([0u8; BLAKE2B_SIZE + 8]);
    let mut params = Zeroizing::new([0u8; 24]);
    let mut tmp = Zeroizing::new([0u8; 4]);

    // Create blake2b hasher
    let mut b2 = ResetOnDrop(crate::hash::blake2b::Blake2bVariable::new(
        None,
        BLAKE2B_SIZE,
    )?);

    // Write parameters
    params[0..4].copy_from_slice(&threads.to_le_bytes());
    params[4..8].copy_from_slice(&key_len.to_le_bytes());
    params[8..12].copy_from_slice(&memory.to_le_bytes());
    params[12..16].copy_from_slice(&time.to_le_bytes());
    params[16..20].copy_from_slice(&VERSION.to_le_bytes());
    params[20..24].copy_from_slice(&(mode as u32).to_le_bytes());

    b2.0.update(&*params);

    let pw_len = u32::try_from(password.len()).map_err(|_| CryptoError::MessageTooLarge)?;
    tmp.copy_from_slice(&pw_len.to_le_bytes());
    b2.0.update(&*tmp);
    b2.0.update(password);

    let salt_len = u32::try_from(salt.len()).map_err(|_| CryptoError::MessageTooLarge)?;
    tmp.copy_from_slice(&salt_len.to_le_bytes());
    b2.0.update(&*tmp);
    b2.0.update(salt);

    let secret_len = u32::try_from(key.len()).map_err(|_| CryptoError::MessageTooLarge)?;
    tmp.copy_from_slice(&secret_len.to_le_bytes());
    b2.0.update(&*tmp);
    b2.0.update(key);

    let data_len = u32::try_from(data.len()).map_err(|_| CryptoError::MessageTooLarge)?;
    tmp.copy_from_slice(&data_len.to_le_bytes());
    b2.0.update(&*tmp);
    b2.0.update(data);

    b2.0.finalize_into(&mut h0[..BLAKE2B_SIZE])?;

    Ok(h0)
}

fn init_blocks(
    h0: &mut [u8; BLAKE2B_SIZE + 8],
    memory: u32,
    threads: u32,
) -> CryptoResult<Argon2Memory> {
    let mut block0 = Zeroizing::new([0u8; 1024]);
    let mut blocks = Argon2Memory::try_new(memory as usize)?;

    for lane in 0..threads {
        let j = (lane * (memory / threads)) as usize;

        // Set lane
        h0[BLAKE2B_SIZE + 4..BLAKE2B_SIZE + 8].copy_from_slice(&lane.to_le_bytes());

        // Generate first block
        h0[BLAKE2B_SIZE..BLAKE2B_SIZE + 4].copy_from_slice(&0u32.to_le_bytes());
        blake2b_hash(&mut *block0, &*h0)?;
        for i in 0..BLOCK_LENGTH {
            blocks.as_mut_slice()[j][i] = u64::from_le_bytes([
                block0[i * 8],
                block0[i * 8 + 1],
                block0[i * 8 + 2],
                block0[i * 8 + 3],
                block0[i * 8 + 4],
                block0[i * 8 + 5],
                block0[i * 8 + 6],
                block0[i * 8 + 7],
            ]);
        }

        // Generate second block
        h0[BLAKE2B_SIZE..BLAKE2B_SIZE + 4].copy_from_slice(&1u32.to_le_bytes());
        blake2b_hash(&mut *block0, &*h0)?;
        for i in 0..BLOCK_LENGTH {
            blocks.as_mut_slice()[j + 1][i] = u64::from_le_bytes([
                block0[i * 8],
                block0[i * 8 + 1],
                block0[i * 8 + 2],
                block0[i * 8 + 3],
                block0[i * 8 + 4],
                block0[i * 8 + 5],
                block0[i * 8 + 6],
                block0[i * 8 + 7],
            ]);
        }
    }

    Ok(blocks)
}

fn process_blocks(
    blocks: &mut [Block],
    time: u32,
    memory: u32,
    threads: u32,
    mode: ArgonMode,
) -> CryptoResult<()> {
    let lanes = memory / threads;
    let segments = lanes / SYNC_POINTS;

    for n in 0..time {
        for slice in 0..SYNC_POINTS {
            for lane in 0..threads {
                process_segment(
                    blocks, memory, n, slice, lane, time, mode, lanes, segments, threads,
                );
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_segment(
    blocks: &mut [Block],
    memory: u32,
    n: u32,
    slice: u32,
    lane: u32,
    time: u32,
    mode: ArgonMode,
    lanes: u32,
    segments: u32,
    threads: u32,
) {
    let mut addresses = Zeroizing::new([0u64; BLOCK_LENGTH]);
    let mut input = Zeroizing::new([0u64; BLOCK_LENGTH]);
    let mut src = Zeroizing::new([0u64; BLOCK_LENGTH]);
    let mut xored = Zeroizing::new([0u64; BLOCK_LENGTH]);
    let zero = [0u64; BLOCK_LENGTH];

    if mode == ArgonMode::ARGON2I
        || (mode == ArgonMode::ARGON2ID && n == 0 && slice < SYNC_POINTS / 2)
    {
        input[0] = n as u64;
        input[1] = lane as u64;
        input[2] = slice as u64;
        input[3] = memory as u64;
        input[4] = time as u64;
        input[5] = mode as u64;
    }

    let mut index = 0u32;
    if n == 0 && slice == 0 {
        index = 2; // we have already generated the first two blocks
        if mode == ArgonMode::ARGON2I || mode == ArgonMode::ARGON2ID {
            input[6] += 1;
            process_block(&mut addresses, &input, &zero);
            *src = *addresses;
            process_block(&mut addresses, &src, &zero);
        }
    }

    let mut offset = (lane * lanes + slice * segments + index) as usize;

    while index < segments {
        let prev = if index == 0 && slice == 0 {
            offset + lanes as usize - 1 // last block in lane
        } else {
            offset - 1
        };

        let random = if mode == ArgonMode::ARGON2I
            || (mode == ArgonMode::ARGON2ID && n == 0 && slice < SYNC_POINTS / 2)
        {
            if index.is_multiple_of(BLOCK_LENGTH as u32) {
                input[6] += 1;
                process_block(&mut addresses, &input, &zero);
                *src = *addresses;
                process_block(&mut addresses, &src, &zero);
            }
            addresses[(index % BLOCK_LENGTH as u32) as usize]
        } else {
            blocks[prev][0]
        };

        let new_offset =
            index_alpha(random, lanes, segments, threads, n, slice, lane, index) as usize;
        for i in 0..BLOCK_LENGTH {
            xored[i] = blocks[prev][i] ^ blocks[new_offset][i];
        }
        process_block_xored(&mut blocks[offset], &xored, true);

        index += 1;
        offset += 1;
    }
}

fn extract_key(blocks: &[Block], memory: u32, threads: u32, key_len: u32) -> CryptoResult<Vec<u8>> {
    let lanes = memory / threads;
    let mut final_block = Zeroizing::new(blocks[(memory - 1) as usize]);

    for lane in 0..(threads - 1) {
        let last_block = &blocks[((lane * lanes) + lanes - 1) as usize];
        for i in 0..BLOCK_LENGTH {
            final_block[i] ^= last_block[i];
        }
    }

    let mut block_bytes = Zeroizing::new([0u8; 1024]);
    for (i, &v) in final_block.iter().enumerate() {
        block_bytes[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }

    let mut key_vec = Vec::new();
    key_vec.try_reserve_exact(key_len as usize).map_err(|_| {
        CryptoError::InvalidParameter(crate::error::ParameterError::Other(
            "argon2: memory allocation failed",
        ))
    })?;
    key_vec.resize(key_len as usize, 0u8);
    let mut key = Zeroizing::new(key_vec);
    blake2b_hash(&mut key, &*block_bytes)?;

    Ok(core::mem::take(&mut *key))
}

#[allow(clippy::too_many_arguments)]
fn index_alpha(
    rand: u64,
    lanes: u32,
    segments: u32,
    threads: u32,
    n: u32,
    slice: u32,
    lane: u32,
    index: u32,
) -> u32 {
    let ref_lane = if n == 0 && slice == 0 {
        lane
    } else {
        ((rand >> 32) % threads as u64) as u32
    };

    let (mut m, s) = if n == 0 {
        let s = 0;
        let mut m = slice * segments;
        if slice == 0 || lane == ref_lane {
            m += index;
        }
        (m, s)
    } else {
        let s = ((slice + 1) % SYNC_POINTS) * segments;
        let mut m = 3 * segments;
        if lane == ref_lane {
            m += index;
        }
        (m, s)
    };

    if index == 0 || lane == ref_lane {
        m -= 1;
    }

    phi(rand, m as u64, s as u64, ref_lane, lanes)
}

fn phi(rand: u64, m: u64, s: u64, lane: u32, lanes: u32) -> u32 {
    let p = rand & 0xFFFFFFFF;
    let p = (p * p) >> 32;
    let p = (p * m) >> 32;
    lane * lanes + ((s + m - (p + 1)) % lanes as u64) as u32
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn argon2_memory_zeroize_clears_all_blocks() {
        let memory = 8u32;
        let threads = 1u32;
        let mut h0 = init_hash(
            b"secret-password",
            b"argon2-salt-bytes",
            b"pepper",
            b"aad",
            1,
            memory,
            threads,
            32,
            ArgonMode::ARGON2ID,
        )
        .unwrap();
        let mut blocks = init_blocks(&mut h0, memory, threads).unwrap();
        process_blocks(
            blocks.as_mut_slice(),
            1,
            memory,
            threads,
            ArgonMode::ARGON2ID,
        )
        .unwrap();

        assert_eq!(blocks.as_slice().len(), memory as usize);
        assert!(blocks
            .as_slice()
            .iter()
            .all(|block| block.iter().any(|&w| w != 0)));

        blocks.zeroize();
        assert_eq!(blocks.as_slice().len(), memory as usize);
        assert!(blocks
            .as_slice()
            .iter()
            .all(|block| block.iter().all(|&w| w == 0)));
    }

    #[test]
    fn argon2_validates_memory_and_verifies_constant_time() {
        assert_eq!(
            id_key(b"pw", b"saltsaltsalt", 1, 0, 1, 32),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidCost
            ))
        );
        assert_eq!(
            id_key(b"pw", b"saltsaltsalt", 1, u32::MAX, 1, 32),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidCost
            ))
        );
        assert_eq!(
            id_key(b"pw", b"saltsaltsalt", 1, 64, 1, 0),
            Err(CryptoError::InvalidLength)
        );
        assert!(matches!(
            Argon2Memory::try_new(usize::MAX),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::Other("argon2: memory allocation failed")
            ))
        ));

        let dk_i = key(b"correct-pw", b"saltsaltsalt", 1, 64, 1, 32).unwrap();
        assert_eq!(
            verify(b"correct-pw", b"saltsaltsalt", 1, 64, 1, &dk_i),
            Ok(())
        );
        assert_eq!(
            verify(b"wrong-pw", b"saltsaltsalt", 1, 64, 1, &dk_i),
            Err(CryptoError::MismatchedHashAndPassword)
        );
        assert_eq!(
            verify(b"correct-pw", b"saltsaltsalt", 1, 64, 1, &[]),
            Err(CryptoError::InvalidLength)
        );

        let dk_id = id_key(b"correct-pw", b"saltsaltsalt", 1, 64, 1, 32).unwrap();
        assert_eq!(
            id_verify(b"correct-pw", b"saltsaltsalt", 1, 64, 1, &dk_id),
            Ok(())
        );
        assert_eq!(
            id_verify(b"wrong-pw", b"saltsaltsalt", 1, 64, 1, &dk_id),
            Err(CryptoError::MismatchedHashAndPassword)
        );
        assert_eq!(
            id_verify(b"correct-pw", b"saltsaltsalt", 1, 64, 1, &[]),
            Err(CryptoError::InvalidLength)
        );
    }
}
