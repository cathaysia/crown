//! ARMv8.2 SHA-3 (`sha3`) Keccak-f[1600] for non-ELF AArch64.
//!
//! One `uint64x2_t` holds a single lane in both halves (`vdupq_n_u64`), so the
//! EOR3/RAX1/XAR/BCAX instructions implement the scalar permutation without
//! mixing two independent states.

use core::arch::aarch64::{
    uint64x2_t, vbcaxq_u64, vdupq_n_u64, veor3q_u64, veorq_u64, vgetq_lane_u64, vrax1q_u64,
    vxarq_u64,
};

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// `r[x][y]` from FIPS 202 Table 2. Lane index is `x + 5y`.
const RHO: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

#[inline]
pub(super) fn supported() -> bool {
    #[cfg(feature = "std")]
    {
        std::arch::is_aarch64_feature_detected!("sha3")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(target_feature = "sha3")
    }
}

/// Applies Keccak-f[1600] in place. Panics if [`supported`] is false.
pub(super) fn keccak_f1600(state: &mut [u8; 200]) {
    assert!(supported(), "crypto/sha3: hardware SHA-3 not supported");
    let mut lanes = [0u64; 25];
    for i in 0..25 {
        lanes[i] = u64::from_le_bytes(state[i * 8..i * 8 + 8].try_into().unwrap());
    }
    // SAFETY: `supported()` verified the `sha3` target feature.
    unsafe { permute(&mut lanes) };
    for i in 0..25 {
        state[i * 8..i * 8 + 8].copy_from_slice(&lanes[i].to_le_bytes());
    }
}

/// Left rotate. `vxarq_u64` is a right rotate by an immediate in `1..=63`,
/// so a left rotate of `r` is a right rotate of `64 - r`. `r == 0` is a copy.
#[target_feature(enable = "sha3")]
#[inline]
fn rol(v: uint64x2_t, zero: uint64x2_t, rot: u32) -> uint64x2_t {
    match rot {
        0 => v,
        1 => vxarq_u64::<63>(v, zero),
        2 => vxarq_u64::<62>(v, zero),
        3 => vxarq_u64::<61>(v, zero),
        6 => vxarq_u64::<58>(v, zero),
        8 => vxarq_u64::<56>(v, zero),
        10 => vxarq_u64::<54>(v, zero),
        14 => vxarq_u64::<50>(v, zero),
        15 => vxarq_u64::<49>(v, zero),
        18 => vxarq_u64::<46>(v, zero),
        20 => vxarq_u64::<44>(v, zero),
        21 => vxarq_u64::<43>(v, zero),
        25 => vxarq_u64::<39>(v, zero),
        27 => vxarq_u64::<37>(v, zero),
        28 => vxarq_u64::<36>(v, zero),
        36 => vxarq_u64::<28>(v, zero),
        39 => vxarq_u64::<25>(v, zero),
        41 => vxarq_u64::<23>(v, zero),
        43 => vxarq_u64::<21>(v, zero),
        44 => vxarq_u64::<20>(v, zero),
        45 => vxarq_u64::<19>(v, zero),
        55 => vxarq_u64::<9>(v, zero),
        56 => vxarq_u64::<8>(v, zero),
        61 => vxarq_u64::<3>(v, zero),
        62 => vxarq_u64::<2>(v, zero),
        _ => v,
    }
}

#[target_feature(enable = "sha3")]
fn permute(lanes: &mut [u64; 25]) {
    let mut a = [vdupq_n_u64(0); 25];
    for i in 0..25 {
        a[i] = vdupq_n_u64(lanes[i]);
    }
    let zero = vdupq_n_u64(0);

    for round in 0..24 {
        let mut c = [zero; 5];
        for x in 0..5 {
            let col = veor3q_u64(a[x], a[x + 5], a[x + 10]);
            c[x] = veor3q_u64(col, a[x + 15], a[x + 20]);
        }
        let mut d = [zero; 5];
        for x in 0..5 {
            // D[x] = C[x - 1] ⊕ ROTL(C[x + 1], 1).
            d[x] = vrax1q_u64(c[(x + 4) % 5], c[(x + 1) % 5]);
        }
        for y in 0..5 {
            for x in 0..5 {
                let i = x + 5 * y;
                a[i] = veorq_u64(a[i], d[x]);
            }
        }

        let mut b = [zero; 25];
        for x in 0..5 {
            for y in 0..5 {
                let rotated = rol(a[x + 5 * y], zero, RHO[x][y]);
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = rotated;
            }
        }

        for y in 0..5 {
            let o = 5 * y;
            let b0 = b[o];
            let b1 = b[o + 1];
            let b2 = b[o + 2];
            let b3 = b[o + 3];
            let b4 = b[o + 4];
            // A[x] = B[x] ⊕ (¬B[x+1] ∧ B[x+2]) = BCAX(B[x], B[x+2], B[x+1]).
            a[o] = vbcaxq_u64(b0, b2, b1);
            a[o + 1] = vbcaxq_u64(b1, b3, b2);
            a[o + 2] = vbcaxq_u64(b2, b4, b3);
            a[o + 3] = vbcaxq_u64(b3, b0, b4);
            a[o + 4] = vbcaxq_u64(b4, b1, b0);
        }

        a[0] = veorq_u64(a[0], vdupq_n_u64(RC[round]));
    }

    for i in 0..25 {
        lanes[i] = vgetq_lane_u64::<0>(a[i]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha3::keccakf::keccak_f1600_generic;

    fn pattern(seed: u8) -> [u8; 200] {
        let mut state = [0u8; 200];
        for (i, byte) in state.iter_mut().enumerate() {
            *byte = seed.wrapping_mul(17).wrapping_add(i as u8).wrapping_mul(3);
        }
        state
    }

    #[cfg(all(target_os = "macos", feature = "std"))]
    #[test]
    fn apple_silicon_supports_sha3() {
        assert!(supported(), "Apple Silicon must support ARMv8.2 SHA-3");
    }

    #[test]
    fn sha3_permutation_matches_scalar() {
        if !supported() {
            return;
        }
        for extra in 0..32u8 {
            let state = pattern(extra);
            let mut expect = state;
            let mut got = state;
            keccak_f1600_generic(&mut expect);
            keccak_f1600(&mut got);
            assert_eq!(got, expect, "seed={extra}");

            // A second round catches an ι/ρ error that happens to match round 0.
            keccak_f1600_generic(&mut expect);
            keccak_f1600(&mut got);
            assert_eq!(got, expect, "seed={extra} round2");
        }
    }
}
