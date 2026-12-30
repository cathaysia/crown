#[cfg(test)]
mod tests;

use crate::aead::ocb3::Ocb3Marker;
use crate::block::BlockCipher;
use crate::error::{CryptoError, CryptoResult};
use zeroize::Zeroize;

/// ARIA block cipher (RFC 5794).
///
/// A 128-bit block cipher supporting 128, 192, and 256-bit keys
/// with 12, 14, and 16 rounds respectively.
pub struct Aria {
    ek: [[u8; 16]; 17],
    dk: [[u8; 16]; 17],
    rounds: usize,
}

impl core::fmt::Debug for Aria {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aria").finish_non_exhaustive()
    }
}

impl super::BlockCipherMarker for Aria {}
impl Ocb3Marker for Aria {}

// S-box 1: AES forward S-box
const SB1: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

// S-box 2
const SB2: [u8; 256] = [
    0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
    0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
    0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
    0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
    0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
    0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
    0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
    0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
    0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
    0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
    0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
    0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
    0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
    0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
    0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
    0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81,
];

// S-box 3: AES inverse S-box
const SB3: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

// S-box 4
const SB4: [u8; 256] = [
    0x30, 0x68, 0x99, 0x1b, 0x87, 0xb9, 0x21, 0x78, 0x50, 0x39, 0xdb, 0xe1, 0x72, 0x09, 0x62, 0x3c,
    0x3e, 0x7e, 0x5e, 0x8e, 0xf1, 0xa0, 0xcc, 0xa3, 0x2a, 0x1d, 0xfb, 0xb6, 0xd6, 0x20, 0xc4, 0x8d,
    0x81, 0x65, 0xf5, 0x89, 0xcb, 0x9d, 0x77, 0xc6, 0x57, 0x43, 0x56, 0x17, 0xd4, 0x40, 0x1a, 0x4d,
    0xc0, 0x63, 0x6c, 0xe3, 0xb7, 0xc8, 0x64, 0x6a, 0x53, 0xaa, 0x38, 0x98, 0x0c, 0xf4, 0x9b, 0xed,
    0x7f, 0x22, 0x76, 0xaf, 0xdd, 0x3a, 0x0b, 0x58, 0x67, 0x88, 0x06, 0xc3, 0x35, 0x0d, 0x01, 0x8b,
    0x8c, 0xc2, 0xe6, 0x5f, 0x02, 0x24, 0x75, 0x93, 0x66, 0x1e, 0xe5, 0xe2, 0x54, 0xd8, 0x10, 0xce,
    0x7a, 0xe8, 0x08, 0x2c, 0x12, 0x97, 0x32, 0xab, 0xb4, 0x27, 0x0a, 0x23, 0xdf, 0xef, 0xca, 0xd9,
    0xb8, 0xfa, 0xdc, 0x31, 0x6b, 0xd1, 0xad, 0x19, 0x49, 0xbd, 0x51, 0x96, 0xee, 0xe4, 0xa8, 0x41,
    0xda, 0xff, 0xcd, 0x55, 0x86, 0x36, 0xbe, 0x61, 0x52, 0xf8, 0xbb, 0x0e, 0x82, 0x48, 0x69, 0x9a,
    0xe0, 0x47, 0x9e, 0x5c, 0x04, 0x4b, 0x34, 0x15, 0x79, 0x26, 0xa7, 0xde, 0x29, 0xae, 0x92, 0xd7,
    0x84, 0xe9, 0xd2, 0xba, 0x5d, 0xf3, 0xc5, 0xb0, 0xbf, 0xa4, 0x3b, 0x71, 0x44, 0x46, 0x2b, 0xfc,
    0xeb, 0x6f, 0xd5, 0xf6, 0x14, 0xfe, 0x7c, 0x70, 0x5a, 0x7d, 0xfd, 0x2f, 0x18, 0x83, 0x16, 0xa5,
    0x91, 0x1f, 0x05, 0x95, 0x74, 0xa9, 0xc1, 0x5b, 0x4a, 0x85, 0x6d, 0x13, 0x07, 0x4f, 0x4e, 0x45,
    0xb2, 0x0f, 0xc9, 0x1c, 0xa6, 0xbc, 0xec, 0x73, 0x90, 0x7b, 0xcf, 0x59, 0x8f, 0xa1, 0xf9, 0x2d,
    0xf2, 0xb1, 0x00, 0x94, 0x37, 0x9f, 0xd0, 0x2e, 0x9c, 0x6e, 0x28, 0x3f, 0x80, 0xf0, 0x3d, 0xd3,
    0x25, 0x8a, 0xb5, 0xe7, 0x42, 0xb3, 0xc7, 0xea, 0xf7, 0x4c, 0x11, 0x33, 0x03, 0xa2, 0xac, 0x60,
];

// Key schedule constants
const C1: [u8; 16] = [
    0x51, 0x7c, 0xc1, 0xb7, 0x27, 0x22, 0x0a, 0x94, 0xfe, 0x13, 0xab, 0xe8, 0xfa, 0x9a, 0x6e, 0xe0,
];
const C2: [u8; 16] = [
    0x6d, 0xb1, 0x4a, 0xcc, 0x9e, 0x21, 0xc8, 0x20, 0xff, 0x28, 0xb1, 0xd5, 0xef, 0x5d, 0xe2, 0xb0,
];
const C3: [u8; 16] = [
    0xdb, 0x92, 0x37, 0x1d, 0x21, 0x26, 0xe9, 0x70, 0x03, 0x24, 0x97, 0x75, 0x04, 0xe8, 0xc9, 0x0e,
];

/// XOR two 128-bit blocks: dst ^= src
#[inline(always)]
fn xor_block(dst: &mut [u8; 16], src: &[u8; 16]) {
    for i in 0..16 {
        dst[i] ^= src[i];
    }
}

/// XOR two 128-bit blocks into a new block
#[inline(always)]
fn xor_blocks(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = *a;
    xor_block(&mut out, b);
    out
}

/// Right rotation of a 128-bit value by `n` bits (0 < n < 128).
/// Right rotation means bits shift right and wrap around to the left.
#[inline]
fn rot_right_128(x: &[u8; 16], n: usize) -> [u8; 16] {
    debug_assert!(n > 0 && n < 128);
    let byte_shift = n / 8;
    let bit_shift = n % 8;
    let mut out = [0u8; 16];

    if bit_shift == 0 {
        for i in 0..16 {
            out[(i + byte_shift) % 16] = x[i];
        }
    } else {
        for i in 0..16 {
            let lo = x[i] >> bit_shift;
            let hi = x[(i + 16 - 1) % 16] << (8 - bit_shift);
            out[(i + byte_shift) % 16] = hi | lo;
        }
    }
    out
}

/// Left rotation of a 128-bit value by `n` bits (0 < n < 128).
#[inline]
fn rot_left_128(x: &[u8; 16], n: usize) -> [u8; 16] {
    debug_assert!(n > 0 && n < 128);
    rot_right_128(x, 128 - n)
}

const fn pack_sbox_u64(table: &[u8; 256]) -> [u64; 32] {
    let mut packed = [0u64; 32];
    let mut i = 0;
    while i < 32 {
        let base = i * 8;
        packed[i] = u64::from_le_bytes([
            table[base],
            table[base + 1],
            table[base + 2],
            table[base + 3],
            table[base + 4],
            table[base + 5],
            table[base + 6],
            table[base + 7],
        ]);
        i += 1;
    }
    packed
}

static SB1_PACKED: [u64; 32] = pack_sbox_u64(&SB1);
static SB2_PACKED: [u64; 32] = pack_sbox_u64(&SB2);
static SB3_PACKED: [u64; 32] = pack_sbox_u64(&SB3);
static SB4_PACKED: [u64; 32] = pack_sbox_u64(&SB4);

#[inline(always)]
fn ct_eq_mask_u64(a: u32, b: u32) -> u64 {
    let diff = a ^ b;
    let is_zero = 1u64.wrapping_sub(((diff | diff.wrapping_neg()) >> 31) as u64);
    core::hint::black_box(0u64.wrapping_sub(is_zero))
}

#[inline(always)]
fn ct_extract_byte(word: u64, lo: u32) -> u8 {
    let mut out = 0u8;
    for b in 0u32..8 {
        let mask = ct_eq_mask_u64(b, lo) as u8;
        out |= ((word >> (b * 8)) as u8) & mask;
    }
    out
}

/// Constant-time 4-byte parallel lookup over a 256-entry S-box scanning all
/// 32 `u64` words linearly with zero secret-dependent indexing or branches.
#[inline]
fn ct_sbox4(packed: &[u64; 32], x0: u8, x1: u8, x2: u8, x3: u8) -> [u8; 4] {
    let (h0, h1, h2, h3) = (
        (x0 >> 3) as u32,
        (x1 >> 3) as u32,
        (x2 >> 3) as u32,
        (x3 >> 3) as u32,
    );
    let (mut w0, mut w1, mut w2, mut w3) = (0u64, 0u64, 0u64, 0u64);
    for (i, &entry) in packed.iter().enumerate() {
        let idx = i as u32;
        w0 |= entry & ct_eq_mask_u64(idx, h0);
        w1 |= entry & ct_eq_mask_u64(idx, h1);
        w2 |= entry & ct_eq_mask_u64(idx, h2);
        w3 |= entry & ct_eq_mask_u64(idx, h3);
    }
    [
        ct_extract_byte(w0, (x0 & 7) as u32),
        ct_extract_byte(w1, (x1 & 7) as u32),
        ct_extract_byte(w2, (x2 & 7) as u32),
        ct_extract_byte(w3, (x3 & 7) as u32),
    ]
}

/// Substitution layer SL1: applies [SB1, SB2, SB3, SB4] repeated 4 times in constant time.
#[inline]
fn sl1(x: &mut [u8; 16]) {
    let c0 = ct_sbox4(&SB1_PACKED, x[0], x[4], x[8], x[12]);
    let c1 = ct_sbox4(&SB2_PACKED, x[1], x[5], x[9], x[13]);
    let c2 = ct_sbox4(&SB3_PACKED, x[2], x[6], x[10], x[14]);
    let c3 = ct_sbox4(&SB4_PACKED, x[3], x[7], x[11], x[15]);
    x[0] = c0[0];
    x[1] = c1[0];
    x[2] = c2[0];
    x[3] = c3[0];
    x[4] = c0[1];
    x[5] = c1[1];
    x[6] = c2[1];
    x[7] = c3[1];
    x[8] = c0[2];
    x[9] = c1[2];
    x[10] = c2[2];
    x[11] = c3[2];
    x[12] = c0[3];
    x[13] = c1[3];
    x[14] = c2[3];
    x[15] = c3[3];
}

/// Substitution layer SL2: applies [SB3, SB4, SB1, SB2] repeated 4 times in constant time.
#[inline]
fn sl2(x: &mut [u8; 16]) {
    let c0 = ct_sbox4(&SB3_PACKED, x[0], x[4], x[8], x[12]);
    let c1 = ct_sbox4(&SB4_PACKED, x[1], x[5], x[9], x[13]);
    let c2 = ct_sbox4(&SB1_PACKED, x[2], x[6], x[10], x[14]);
    let c3 = ct_sbox4(&SB2_PACKED, x[3], x[7], x[11], x[15]);
    x[0] = c0[0];
    x[1] = c1[0];
    x[2] = c2[0];
    x[3] = c3[0];
    x[4] = c0[1];
    x[5] = c1[1];
    x[6] = c2[1];
    x[7] = c3[1];
    x[8] = c0[2];
    x[9] = c1[2];
    x[10] = c2[2];
    x[11] = c3[2];
    x[12] = c0[3];
    x[13] = c1[3];
    x[14] = c2[3];
    x[15] = c3[3];
}

/// Diffusion layer A (involution).
#[inline]
fn diffusion_a(x: &[u8; 16]) -> [u8; 16] {
    let mut y = [0u8; 16];
    y[0] = x[3] ^ x[4] ^ x[6] ^ x[8] ^ x[9] ^ x[13] ^ x[14];
    y[1] = x[2] ^ x[5] ^ x[7] ^ x[8] ^ x[9] ^ x[12] ^ x[15];
    y[2] = x[1] ^ x[4] ^ x[6] ^ x[10] ^ x[11] ^ x[12] ^ x[15];
    y[3] = x[0] ^ x[5] ^ x[7] ^ x[10] ^ x[11] ^ x[13] ^ x[14];
    y[4] = x[0] ^ x[2] ^ x[5] ^ x[8] ^ x[11] ^ x[14] ^ x[15];
    y[5] = x[1] ^ x[3] ^ x[4] ^ x[9] ^ x[10] ^ x[14] ^ x[15];
    y[6] = x[0] ^ x[2] ^ x[7] ^ x[9] ^ x[10] ^ x[12] ^ x[13];
    y[7] = x[1] ^ x[3] ^ x[6] ^ x[8] ^ x[11] ^ x[12] ^ x[13];
    y[8] = x[0] ^ x[1] ^ x[4] ^ x[7] ^ x[10] ^ x[13] ^ x[15];
    y[9] = x[0] ^ x[1] ^ x[5] ^ x[6] ^ x[11] ^ x[12] ^ x[14];
    y[10] = x[2] ^ x[3] ^ x[5] ^ x[6] ^ x[8] ^ x[13] ^ x[15];
    y[11] = x[2] ^ x[3] ^ x[4] ^ x[7] ^ x[9] ^ x[12] ^ x[14];
    y[12] = x[1] ^ x[2] ^ x[6] ^ x[7] ^ x[9] ^ x[11] ^ x[12];
    y[13] = x[0] ^ x[3] ^ x[6] ^ x[7] ^ x[8] ^ x[10] ^ x[13];
    y[14] = x[0] ^ x[3] ^ x[4] ^ x[5] ^ x[9] ^ x[11] ^ x[14];
    y[15] = x[1] ^ x[2] ^ x[4] ^ x[5] ^ x[8] ^ x[10] ^ x[15];
    y
}

/// Round function FO: FO(D, RK) = A(SL1(D ^ RK))
#[inline]
fn fo(d: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    let mut t = xor_blocks(d, rk);
    sl1(&mut t);
    diffusion_a(&t)
}

/// Round function FE: FE(D, RK) = A(SL2(D ^ RK))
#[inline]
fn fe(d: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    let mut t = xor_blocks(d, rk);
    sl2(&mut t);
    diffusion_a(&t)
}

impl Aria {
    fn zeroize_secrets(&mut self) {
        for rk in &mut self.ek {
            rk.zeroize();
        }
        for rk in &mut self.dk {
            rk.zeroize();
        }
        self.rounds.zeroize();
    }

    /// Create a new ARIA cipher instance.
    ///
    /// Key must be 16, 24, or 32 bytes for ARIA-128, ARIA-192, or ARIA-256.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        let rounds = match key.len() {
            16 => 12,
            24 => 14,
            32 => 16,
            _ => {
                return Err(CryptoError::InvalidKeySize {
                    expected: "16, 24, or 32",
                    actual: key.len(),
                });
            }
        };

        // Select CK1, CK2, CK3 based on key size
        let (ck1, ck2, ck3) = match key.len() {
            16 => (&C1, &C2, &C3),
            24 => (&C2, &C3, &C1),
            32 => (&C3, &C1, &C2),
            _ => unreachable!(),
        };

        // KL || KR = Key padded to 256 bits
        let mut kl = [0u8; 16];
        let mut kr = [0u8; 16];
        if key.len() <= 16 {
            kl[..key.len()].copy_from_slice(key);
        } else if key.len() <= 32 {
            kl.copy_from_slice(&key[..16]);
            let remaining = key.len() - 16;
            kr[..remaining].copy_from_slice(&key[16..]);
        }

        // W0 = KL
        let mut w0 = kl;
        // W1 = FO(W0, CK1) ^ KR
        let mut w1 = fo(&w0, ck1);
        xor_block(&mut w1, &kr);
        // W2 = FE(W1, CK2) ^ W0
        let mut w2 = fe(&w1, ck2);
        xor_block(&mut w2, &w0);
        // W3 = FO(W2, CK3) ^ W1
        let mut w3 = fo(&w2, ck3);
        xor_block(&mut w3, &w1);

        // Generate all 17 encryption round keys
        let mut ek = [[0u8; 16]; 17];

        // ek1  = W0 ^ (W1 >>> 19)
        ek[0] = xor_blocks(&w0, &rot_right_128(&w1, 19));
        // ek2  = W1 ^ (W2 >>> 19)
        ek[1] = xor_blocks(&w1, &rot_right_128(&w2, 19));
        // ek3  = W2 ^ (W3 >>> 19)
        ek[2] = xor_blocks(&w2, &rot_right_128(&w3, 19));
        // ek4  = (W0 >>> 19) ^ W3
        ek[3] = xor_blocks(&rot_right_128(&w0, 19), &w3);
        // ek5  = W0 ^ (W1 >>> 31)
        ek[4] = xor_blocks(&w0, &rot_right_128(&w1, 31));
        // ek6  = W1 ^ (W2 >>> 31)
        ek[5] = xor_blocks(&w1, &rot_right_128(&w2, 31));
        // ek7  = W2 ^ (W3 >>> 31)
        ek[6] = xor_blocks(&w2, &rot_right_128(&w3, 31));
        // ek8  = (W0 >>> 31) ^ W3
        ek[7] = xor_blocks(&rot_right_128(&w0, 31), &w3);
        // ek9  = W0 ^ (W1 <<< 61)
        ek[8] = xor_blocks(&w0, &rot_left_128(&w1, 61));
        // ek10 = W1 ^ (W2 <<< 61)
        ek[9] = xor_blocks(&w1, &rot_left_128(&w2, 61));
        // ek11 = W2 ^ (W3 <<< 61)
        ek[10] = xor_blocks(&w2, &rot_left_128(&w3, 61));
        // ek12 = (W0 <<< 61) ^ W3
        ek[11] = xor_blocks(&rot_left_128(&w0, 61), &w3);
        // ek13 = W0 ^ (W1 <<< 31)
        ek[12] = xor_blocks(&w0, &rot_left_128(&w1, 31));
        // ek14 = W1 ^ (W2 <<< 31)
        ek[13] = xor_blocks(&w1, &rot_left_128(&w2, 31));
        // ek15 = W2 ^ (W3 <<< 31)
        ek[14] = xor_blocks(&w2, &rot_left_128(&w3, 31));
        // ek16 = (W0 <<< 31) ^ W3
        ek[15] = xor_blocks(&rot_left_128(&w0, 31), &w3);
        // ek17 = W0 ^ (W1 <<< 19)
        ek[16] = xor_blocks(&w0, &rot_left_128(&w1, 19));

        // Generate decryption round keys
        // dk1 = ek_{n+1}, dk2 = A(ek_n), ..., dk_n = A(ek_2), dk_{n+1} = ek_1
        let n = rounds; // number of rounds
        let num_keys = n + 1; // number of round keys needed
        let mut dk = [[0u8; 16]; 17];
        dk[0] = ek[n]; // dk1 = ek_{n+1}
        for i in 1..n {
            dk[i] = diffusion_a(&ek[n - i]); // dk_{i+1} = A(ek_{n+1-i})
        }
        dk[n] = ek[0]; // dk_{n+1} = ek_1

        // Zero out unused keys for cleanliness
        for i in num_keys..17 {
            dk[i] = [0u8; 16];
        }

        kl.zeroize();
        kr.zeroize();
        w0.zeroize();
        w1.zeroize();
        w2.zeroize();
        w3.zeroize();

        Ok(Self { ek, dk, rounds })
    }

    /// Encrypt/decrypt a single block using the given round keys.
    #[inline]
    fn crypt_block(inout: &mut [u8], rk: &[[u8; 16]; 17], rounds: usize) {
        let mut p = [0u8; 16];
        p.copy_from_slice(&inout[..16]);

        // Rounds 1 through n-1
        // Odd rounds use FO, even rounds use FE (1-indexed)
        for i in 0..(rounds - 1) {
            if i % 2 == 0 {
                // odd round (1,3,5,...) -> FO
                p = fo(&p, &rk[i]);
            } else {
                // even round (2,4,6,...) -> FE
                p = fe(&p, &rk[i]);
            }
        }

        // Last round: C = SL2(P_{n-1} ^ ek_n) ^ ek_{n+1}
        // (for odd n, the last round would use SL1 based on the alternating pattern,
        //  but RFC 5794 specifies the final round always uses SL2 since the last
        //  "full" round is n-1 and the final operation is different)
        //
        // Since rounds is always even (12, 14, 16), round n is even-indexed (0-based: rounds-1),
        // which corresponds to an odd 1-indexed round. But the final round is special:
        // it applies the substitution of the would-be next round type but skips diffusion.
        // For even n: round n-1 (0-based) is odd (1-indexed: n is even),
        // so the last full round was FE, and the final operation uses SL1... NO.
        //
        // Let me re-read the spec carefully:
        // The encryption process alternates FO and FE starting with FO for round 1.
        // After rounds 1 to n-1, the final step is:
        //   C = SL_final(P_{n-1} ^ ek_n) ^ ek_{n+1}
        // where SL_final is the substitution that would be used in round n.
        //
        // Round n is even (since n=12,14,16), so FE would be used, which uses SL2.
        // So the final round applies SL2.

        // Apply the final round
        let mut t = xor_blocks(&p, &rk[rounds - 1]);
        sl2(&mut t);
        xor_block(&mut t, &rk[rounds]);

        inout[..16].copy_from_slice(&t);
        p.zeroize();
        t.zeroize();
    }
}

impl Zeroize for Aria {
    fn zeroize(&mut self) {
        self.zeroize_secrets();
    }
}

impl Drop for Aria {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl BlockCipher for Aria {
    fn block_size(&self) -> usize {
        16
    }

    fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != self.block_size() {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        Self::crypt_block(inout, &self.ek, self.rounds);
        Ok(())
    }

    fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != self.block_size() {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        Self::crypt_block(inout, &self.dk, self.rounds);
        Ok(())
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn aria_ct_sboxes_match_reference_tables() {
        for x in 0u8..=255 {
            let mut b1 = [x; 16];
            sl1(&mut b1);
            for lane in 0..4 {
                assert_eq!(b1[lane * 4], SB1[x as usize]);
                assert_eq!(b1[lane * 4 + 1], SB2[x as usize]);
                assert_eq!(b1[lane * 4 + 2], SB3[x as usize]);
                assert_eq!(b1[lane * 4 + 3], SB4[x as usize]);
            }
            let mut b2 = [x; 16];
            sl2(&mut b2);
            for lane in 0..4 {
                assert_eq!(b2[lane * 4], SB3[x as usize]);
                assert_eq!(b2[lane * 4 + 1], SB4[x as usize]);
                assert_eq!(b2[lane * 4 + 2], SB1[x as usize]);
                assert_eq!(b2[lane * 4 + 3], SB2[x as usize]);
            }
        }
    }

    #[test]
    fn aria_zeroize_clears_round_keys() {
        let mut cipher = Aria::new(&[0x22u8; 16]).unwrap();
        assert_ne!(cipher.ek, [[0u8; 16]; 17]);
        cipher.zeroize_secrets();
        assert_eq!(cipher.ek, [[0u8; 16]; 17]);
        assert_eq!(cipher.dk, [[0u8; 16]; 17]);
        assert_eq!(cipher.rounds, 0);
    }
}
