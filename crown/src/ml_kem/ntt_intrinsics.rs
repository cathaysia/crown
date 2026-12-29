//! Cross-OS `core::arch` SIMD-accelerated ML-KEM NTT, inverse NTT, and
//! pointwise multiplication (8-lane NEON on `aarch64`, 16-lane AVX2 on `x86_64`).
//!
//! Uses signed 16-bit Montgomery multiplication (`R = 2^16`, `Q = 3329`,
//! `Q^{-1} mod 2^16 = -3327`) and signed Barrett reduction (`V = round(2^26/Q)
//! = 20159`), finishing with branchless canonical reduction into `[0, Q)` so
//! outputs are bit-for-bit identical to [`super::ntt`].

use super::ntt::{Poly, GAMMAS, INVERSE_DEGREE, INV_ZETAS, N, Q, ZETAS};

const Q_I16: i16 = Q as i16;
/// `q^{-1} mod 2^16 = 62209 ≡ -3327 (mod 2^16)` (`3329 * (-3327) ≡ 1 mod 2^16`).
const QINV: i16 = -3327;
/// `round(2^26 / q) = 20159` for signed 16-bit Barrett reduction.
const BARRETT_V: i16 = 20159;
/// `2^32 mod q = 1353`, used to enter Montgomery domain (`R = 2^16`).
const R2_MOD_Q: i16 = 1353;
const R2_MOD_Q_QINV: i16 = R2_MOD_Q.wrapping_mul(QINV);
/// `(128^{-1} * 2^16) mod q = 512`.
const INV_DEG_MONT: i16 = to_mont_centered(INVERSE_DEGREE);
const INV_DEG_MONT_QINV: i16 = INV_DEG_MONT.wrapping_mul(QINV);

/// Converts `x ∈ [0, Q)` to centered Montgomery form `(x * 2^16) mod Q ∈ [-1664, 1664]`.
const fn to_mont_centered(x: u16) -> i16 {
    let m = ((x as u32 * 65536) % Q as u32) as i32;
    if m > (Q as i32) / 2 {
        (m - Q as i32) as i16
    } else {
        m as i16
    }
}

const ZETAS_MONT: [i16; 128] = {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = to_mont_centered(ZETAS[i]);
        i += 1;
    }
    out
};

const ZETAS_MONT_QINV: [i16; 128] = {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = ZETAS_MONT[i].wrapping_mul(QINV);
        i += 1;
    }
    out
};

const INV_ZETAS_MONT: [i16; 127] = {
    let mut out = [0i16; 127];
    let mut i = 0;
    while i < 127 {
        out[i] = to_mont_centered(INV_ZETAS[i]);
        i += 1;
    }
    out
};

const INV_ZETAS_MONT_QINV: [i16; 127] = {
    let mut out = [0i16; 127];
    let mut i = 0;
    while i < 127 {
        out[i] = INV_ZETAS_MONT[i].wrapping_mul(QINV);
        i += 1;
    }
    out
};

const GAMMAS_MONT: [i16; 128] = {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = to_mont_centered(GAMMAS[i]);
        i += 1;
    }
    out
};

const GAMMAS_MONT_QINV: [i16; 128] = {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = GAMMAS_MONT[i].wrapping_mul(QINV);
        i += 1;
    }
    out
};

#[cfg(target_arch = "x86_64")]
const ZETAS_L8: [i16; 128] = expand_repeat_8(&ZETAS_MONT, 16);
#[cfg(target_arch = "x86_64")]
const ZETAS_L8_QINV: [i16; 128] = expand_repeat_8(&ZETAS_MONT_QINV, 16);

const ZETAS_L4: [i16; 128] = expand_repeat_4(&ZETAS_MONT, 32);
const ZETAS_L4_QINV: [i16; 128] = expand_repeat_4(&ZETAS_MONT_QINV, 32);

const ZETAS_L2: [i16; 128] = expand_repeat_2(&ZETAS_MONT, 64);
const ZETAS_L2_QINV: [i16; 128] = expand_repeat_2(&ZETAS_MONT_QINV, 64);

const INV_ZETAS_L2: [i16; 128] = expand_repeat_2(&INV_ZETAS_MONT, 0);
const INV_ZETAS_L2_QINV: [i16; 128] = expand_repeat_2(&INV_ZETAS_MONT_QINV, 0);

const INV_ZETAS_L4: [i16; 128] = expand_repeat_4(&INV_ZETAS_MONT, 64);
const INV_ZETAS_L4_QINV: [i16; 128] = expand_repeat_4(&INV_ZETAS_MONT_QINV, 64);

#[cfg(target_arch = "x86_64")]
const INV_ZETAS_L8: [i16; 128] = expand_repeat_8(&INV_ZETAS_MONT, 96);
#[cfg(target_arch = "x86_64")]
const INV_ZETAS_L8_QINV: [i16; 128] = expand_repeat_8(&INV_ZETAS_MONT_QINV, 96);

#[cfg(target_arch = "x86_64")]
const fn expand_repeat_8(src: &[i16], offset: usize) -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 16 {
        let v = src[offset + i];
        let mut j = 0;
        while j < 8 {
            out[8 * i + j] = v;
            j += 1;
        }
        i += 1;
    }
    out
}

const fn expand_repeat_4(src: &[i16], offset: usize) -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 32 {
        let v = src[offset + i];
        out[4 * i] = v;
        out[4 * i + 1] = v;
        out[4 * i + 2] = v;
        out[4 * i + 3] = v;
        i += 1;
    }
    out
}

const fn expand_repeat_2(src: &[i16], offset: usize) -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut i = 0;
    while i < 64 {
        let v = src[offset + i];
        out[2 * i] = v;
        out[2 * i + 1] = v;
        i += 1;
    }
    out
}

/// Returns `true` when SIMD ML-KEM NTT intrinsics are available on this CPU.
#[inline]
pub(super) fn supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        #[cfg(feature = "std")]
        {
            cfg!(target_endian = "little") && std::arch::is_aarch64_feature_detected!("neon")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(target_endian = "little", target_feature = "neon"))
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!("avx2")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = "avx2")
        }
    }
}

/// Vectorized in-place forward NTT (outputs canonically in `[0, Q)`).
///
/// # Panics
/// Panics if [`supported()`] is `false`.
pub(super) fn ntt(f: &mut Poly) {
    assert!(supported(), "ml-kem: SIMD NTT not supported");
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `supported()` verified little-endian layout and NEON.
    unsafe {
        aarch64_neon::ntt(f);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `supported()` verified AVX2.
    unsafe {
        x86_64_avx2::ntt(f);
    }
}

/// Vectorized in-place inverse NTT (outputs canonically in `[0, Q)`).
///
/// # Panics
/// Panics if [`supported()`] is `false`.
pub(super) fn intt(f: &mut Poly) {
    assert!(supported(), "ml-kem: SIMD INTT not supported");
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `supported()` verified little-endian layout and NEON.
    unsafe {
        aarch64_neon::intt(f);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `supported()` verified AVX2.
    unsafe {
        x86_64_avx2::intt(f);
    }
}

/// Vectorized pointwise NTT multiplication (outputs canonically in `[0, Q)`).
///
/// # Panics
/// Panics if [`supported()`] is `false`.
pub(super) fn mul_pointwise(a: &Poly, b: &Poly) -> Poly {
    assert!(supported(), "ml-kem: SIMD mul_pointwise not supported");
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `supported()` verified little-endian layout and NEON.
    unsafe {
        aarch64_neon::mul_pointwise(a, b)
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `supported()` verified AVX2.
    unsafe {
        x86_64_avx2::mul_pointwise(a, b)
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64_neon {
    use core::arch::aarch64::{
        int16x8_t, vaddq_s16, vandq_s16, vcombine_s16, vdupq_n_s16, vget_high_s16, vget_low_s16,
        vhsubq_s16, vld1q_s16, vmlsq_s16, vmulq_n_s16, vmulq_s16, vqdmulhq_n_s16, vqdmulhq_s16,
        vreinterpretq_s16_s32, vreinterpretq_s32_s16, vrshrq_n_s16, vshrq_n_s16, vst1q_s16,
        vsubq_s16, vtrn1q_s32, vtrn2q_s32, vuzp1q_s16, vuzp1q_s32, vuzp2q_s16, vuzp2q_s32,
        vzip1q_s16, vzip1q_s32, vzip2q_s16, vzip2q_s32,
    };

    use super::{
        Poly, BARRETT_V, GAMMAS_MONT, GAMMAS_MONT_QINV, INV_DEG_MONT, INV_DEG_MONT_QINV,
        INV_ZETAS_L2, INV_ZETAS_L2_QINV, INV_ZETAS_L4, INV_ZETAS_L4_QINV, INV_ZETAS_MONT,
        INV_ZETAS_MONT_QINV, N, QINV, Q_I16, R2_MOD_Q, R2_MOD_Q_QINV, ZETAS_L2, ZETAS_L2_QINV,
        ZETAS_L4, ZETAS_L4_QINV, ZETAS_MONT, ZETAS_MONT_QINV,
    };

    #[target_feature(enable = "neon")]
    #[inline]
    fn load_i16x8_u16(slice: &[u16]) -> int16x8_t {
        debug_assert!(slice.len() >= 8);
        // SAFETY: `u16` and `i16` share identical size and alignment, and callers pass slices of `>= 8` elements.
        unsafe { vld1q_s16(slice.as_ptr().cast::<i16>()) }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn load_i16x8(slice: &[i16]) -> int16x8_t {
        debug_assert!(slice.len() >= 8);
        // SAFETY: callers pass slices of `>= 8` `i16` elements.
        unsafe { vld1q_s16(slice.as_ptr()) }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn store_i16x8_u16(slice: &mut [u16], v: int16x8_t) {
        debug_assert!(slice.len() >= 8);
        // SAFETY: `u16` and `i16` share identical size and alignment, and callers pass mutable slices of `>= 8` elements.
        unsafe { vst1q_s16(slice.as_mut_ptr().cast::<i16>(), v) }
    }

    /// Computes `a * z * 2^{-16} mod q` using precomputed `(z, z * QINV mod 2^16)`.
    #[target_feature(enable = "neon")]
    #[inline]
    fn fqmul_scalar(a: int16x8_t, z: i16, z_qinv: i16, q: int16x8_t) -> int16x8_t {
        let hi = vqdmulhq_n_s16(a, z);
        let m = vmulq_n_s16(a, z_qinv);
        let mq = vqdmulhq_s16(m, q);
        vhsubq_s16(hi, mq)
    }

    /// Computes `a * z * 2^{-16} mod q` with vector twiddles `(z, z * QINV mod 2^16)`.
    #[target_feature(enable = "neon")]
    #[inline]
    fn fqmul_vec(a: int16x8_t, z: int16x8_t, z_qinv: int16x8_t, q: int16x8_t) -> int16x8_t {
        let hi = vqdmulhq_s16(a, z);
        let m = vmulq_s16(a, z_qinv);
        let mq = vqdmulhq_s16(m, q);
        vhsubq_s16(hi, mq)
    }

    /// Computes `a * b * 2^{-16} mod q` for general vectors `a, b` (`|b| <= 3328`).
    #[target_feature(enable = "neon")]
    #[inline]
    fn fqmul_dyn(a: int16x8_t, b: int16x8_t, qinv: int16x8_t, q: int16x8_t) -> int16x8_t {
        let hi = vqdmulhq_s16(a, b);
        let lo = vmulq_s16(a, b);
        let m = vmulq_s16(lo, qinv);
        let mq = vqdmulhq_s16(m, q);
        vhsubq_s16(hi, mq)
    }

    /// Reduces any `a: i16` into `[-1665, 1665] ⊂ (-Q, Q)`.
    #[target_feature(enable = "neon")]
    #[inline]
    fn barrett_reduce(a: int16x8_t, v: int16x8_t, q: int16x8_t) -> int16x8_t {
        let t = vrshrq_n_s16::<11>(vqdmulhq_s16(a, v));
        vmlsq_s16(a, t, q)
    }

    /// Maps `r ∈ (-Q, Q)` branchlessly into `[0, Q)`.
    #[target_feature(enable = "neon")]
    #[inline]
    fn cond_add_q(r: int16x8_t, q: int16x8_t) -> int16x8_t {
        let mask = vshrq_n_s16::<15>(r);
        vaddq_s16(r, vandq_s16(mask, q))
    }

    /// Maps any `a: i16` branchlessly into `[0, Q)`.
    #[target_feature(enable = "neon")]
    #[inline]
    pub(super) fn to_canonical(a: int16x8_t, v: int16x8_t, q: int16x8_t) -> int16x8_t {
        cond_add_q(barrett_reduce(a, v, q), q)
    }

    #[target_feature(enable = "neon")]
    pub(super) fn ntt(f: &mut Poly) {
        let q = vdupq_n_s16(Q_I16);
        let v = vdupq_n_s16(BARRETT_V);

        // Outer layers: len = 128, 64, 32, 16, 8 (each butterfly spans >= 8 lanes).
        let mut k = 1usize;
        let mut len = N / 2;
        while len >= 8 {
            let mut start = 0usize;
            while start < N {
                let z = ZETAS_MONT[k];
                let z_qinv = ZETAS_MONT_QINV[k];
                k += 1;

                let mut j = start;
                while j < start + len {
                    let lo = load_i16x8_u16(&f[j..j + 8]);
                    let hi = load_i16x8_u16(&f[j + len..j + len + 8]);
                    let t = fqmul_scalar(hi, z, z_qinv, q);
                    store_i16x8_u16(&mut f[j..j + 8], vaddq_s16(lo, t));
                    store_i16x8_u16(&mut f[j + len..j + len + 8], vsubq_s16(lo, t));
                    j += 8;
                }
                start += 2 * len;
            }
            len /= 2;
        }

        // Inner layers (len = 4 and len = 2) fused with canonical reduction,
        // processing 16 coefficients (two 8-lane vectors) per iteration.
        for blk in 0..16 {
            let off = 16 * blk;
            let v0 = load_i16x8_u16(&f[off..off + 8]);
            let v1 = load_i16x8_u16(&f[off + 8..off + 16]);

            // Layer len = 4: lo = [0..3, 8..11], hi = [4..7, 12..15].
            let lo4 = vcombine_s16(vget_low_s16(v0), vget_low_s16(v1));
            let hi4 = vcombine_s16(vget_high_s16(v0), vget_high_s16(v1));
            let z4 = load_i16x8(&ZETAS_L4[8 * blk..8 * blk + 8]);
            let z4_qinv = load_i16x8(&ZETAS_L4_QINV[8 * blk..8 * blk + 8]);
            let t4 = fqmul_vec(hi4, z4, z4_qinv, q);
            let lo4_p = vreinterpretq_s32_s16(vaddq_s16(lo4, t4));
            let hi4_p = vreinterpretq_s32_s16(vsubq_s16(lo4, t4));

            // Layer len = 2: e = [(0,1),(4,5),(8,9),(12,13)], o = [(2,3),(6,7),(10,11),(14,15)].
            let e = vreinterpretq_s16_s32(vtrn1q_s32(lo4_p, hi4_p));
            let o = vreinterpretq_s16_s32(vtrn2q_s32(lo4_p, hi4_p));
            let z2 = load_i16x8(&ZETAS_L2[8 * blk..8 * blk + 8]);
            let z2_qinv = load_i16x8(&ZETAS_L2_QINV[8 * blk..8 * blk + 8]);
            let t2 = fqmul_vec(o, z2, z2_qinv, q);
            let e_out = vreinterpretq_s32_s16(to_canonical(vaddq_s16(e, t2), v, q));
            let o_out = vreinterpretq_s32_s16(to_canonical(vsubq_s16(e, t2), v, q));

            // Unpack back to sequential [0..7] and [8..15].
            store_i16x8_u16(
                &mut f[off..off + 8],
                vreinterpretq_s16_s32(vzip1q_s32(e_out, o_out)),
            );
            store_i16x8_u16(
                &mut f[off + 8..off + 16],
                vreinterpretq_s16_s32(vzip2q_s32(e_out, o_out)),
            );
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) fn intt(f: &mut Poly) {
        let q = vdupq_n_s16(Q_I16);
        let v = vdupq_n_s16(BARRETT_V);

        // Inner layers (offset = 2 and offset = 4), 16 coefficients per iteration.
        for blk in 0..16 {
            let off = 16 * blk;
            let v0 = vreinterpretq_s32_s16(load_i16x8_u16(&f[off..off + 8]));
            let v1 = vreinterpretq_s32_s16(load_i16x8_u16(&f[off + 8..off + 16]));

            // Layer offset = 2.
            let e = vreinterpretq_s16_s32(vuzp1q_s32(v0, v1));
            let o = vreinterpretq_s16_s32(vuzp2q_s32(v0, v1));
            let iz2 = load_i16x8(&INV_ZETAS_L2[8 * blk..8 * blk + 8]);
            let iz2_qinv = load_i16x8(&INV_ZETAS_L2_QINV[8 * blk..8 * blk + 8]);
            let e_p = vreinterpretq_s32_s16(vaddq_s16(e, o));
            let o_p = vreinterpretq_s32_s16(fqmul_vec(vsubq_s16(e, o), iz2, iz2_qinv, q));

            // Layer offset = 4.
            let lo4 = vreinterpretq_s16_s32(vtrn1q_s32(e_p, o_p));
            let hi4 = vreinterpretq_s16_s32(vtrn2q_s32(e_p, o_p));
            let iz4 = load_i16x8(&INV_ZETAS_L4[8 * blk..8 * blk + 8]);
            let iz4_qinv = load_i16x8(&INV_ZETAS_L4_QINV[8 * blk..8 * blk + 8]);
            let lo4_p = vaddq_s16(lo4, hi4);
            let hi4_p = fqmul_vec(vsubq_s16(lo4, hi4), iz4, iz4_qinv, q);

            store_i16x8_u16(
                &mut f[off..off + 8],
                vcombine_s16(vget_low_s16(lo4_p), vget_low_s16(hi4_p)),
            );
            store_i16x8_u16(
                &mut f[off + 8..off + 16],
                vcombine_s16(vget_high_s16(lo4_p), vget_high_s16(hi4_p)),
            );
        }

        // Layer offset = 8 with Barrett reduction on both outputs.
        let mut ri = 96usize;
        let mut start = 0usize;
        while start < N {
            let z = INV_ZETAS_MONT[ri];
            let z_qinv = INV_ZETAS_MONT_QINV[ri];
            ri += 1;

            let even = load_i16x8_u16(&f[start..start + 8]);
            let odd = load_i16x8_u16(&f[start + 8..start + 16]);
            let sum = barrett_reduce(vaddq_s16(even, odd), v, q);
            let diff = barrett_reduce(fqmul_scalar(vsubq_s16(even, odd), z, z_qinv, q), v, q);
            store_i16x8_u16(&mut f[start..start + 8], sum);
            store_i16x8_u16(&mut f[start + 8..start + 16], diff);
            start += 16;
        }

        // Outer layers: offset = 16, 32, 64, 128.
        let mut offset = 16usize;
        while offset < N {
            let mut start = 0usize;
            while start < N {
                let z = INV_ZETAS_MONT[ri];
                let z_qinv = INV_ZETAS_MONT_QINV[ri];
                ri += 1;

                let mut j = start;
                while j < start + offset {
                    let even = load_i16x8_u16(&f[j..j + 8]);
                    let odd = load_i16x8_u16(&f[j + offset..j + offset + 8]);
                    store_i16x8_u16(&mut f[j..j + 8], vaddq_s16(even, odd));
                    store_i16x8_u16(
                        &mut f[j + offset..j + offset + 8],
                        fqmul_scalar(vsubq_s16(even, odd), z, z_qinv, q),
                    );
                    j += 8;
                }
                start += 2 * offset;
            }
            offset *= 2;
        }

        // Final scaling by 128^{-1} mod q followed by branchless canonical mapping into [0, Q).
        let mut i = 0usize;
        while i < N {
            let x = load_i16x8_u16(&f[i..i + 8]);
            let scaled = fqmul_scalar(x, INV_DEG_MONT, INV_DEG_MONT_QINV, q);
            store_i16x8_u16(&mut f[i..i + 8], cond_add_q(scaled, q));
            i += 8;
        }
    }

    #[target_feature(enable = "neon")]
    pub(super) fn mul_pointwise(a: &Poly, b: &Poly) -> Poly {
        let mut out = [0u16; N];

        let q = vdupq_n_s16(Q_I16);
        let qinv = vdupq_n_s16(QINV);
        let v = vdupq_n_s16(BARRETT_V);

        for blk in 0..16 {
            let off = 16 * blk;
            let a_lo = load_i16x8_u16(&a[off..off + 8]);
            let a_hi = load_i16x8_u16(&a[off + 8..off + 16]);
            let b_lo = load_i16x8_u16(&b[off..off + 8]);
            let b_hi = load_i16x8_u16(&b[off + 8..off + 16]);

            let a0 = vuzp1q_s16(a_lo, a_hi);
            let a1 = vuzp2q_s16(a_lo, a_hi);
            let b0 = vuzp1q_s16(b_lo, b_hi);
            let b1 = vuzp2q_s16(b_lo, b_hi);

            let b0_m = fqmul_scalar(b0, R2_MOD_Q, R2_MOD_Q_QINV, q);
            let b1_m = fqmul_scalar(b1, R2_MOD_Q, R2_MOD_Q_QINV, q);

            let g = load_i16x8(&GAMMAS_MONT[8 * blk..8 * blk + 8]);
            let g_qinv = load_i16x8(&GAMMAS_MONT_QINV[8 * blk..8 * blk + 8]);

            let a0b0 = fqmul_dyn(a0, b0_m, qinv, q);
            let a1b1 = fqmul_dyn(a1, b1_m, qinv, q);
            let a1b1g = fqmul_vec(a1b1, g, g_qinv, q);
            let c0 = to_canonical(vaddq_s16(a0b0, a1b1g), v, q);

            let a0b1 = fqmul_dyn(a0, b1_m, qinv, q);
            let a1b0 = fqmul_dyn(a1, b0_m, qinv, q);
            let c1 = to_canonical(vaddq_s16(a0b1, a1b0), v, q);

            store_i16x8_u16(&mut out[off..off + 8], vzip1q_s16(c0, c1));
            store_i16x8_u16(&mut out[off + 8..off + 16], vzip2q_s16(c0, c1));
        }

        out
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_64_avx2 {
    use core::arch::x86_64::{
        __m256i, _mm256_add_epi16, _mm256_and_si256, _mm256_loadu_si256, _mm256_mulhi_epi16,
        _mm256_mullo_epi16, _mm256_permute2x128_si256, _mm256_permute4x64_epi64, _mm256_set1_epi16,
        _mm256_setr_epi8, _mm256_shuffle_epi32, _mm256_shuffle_epi8, _mm256_srai_epi16,
        _mm256_storeu_si256, _mm256_sub_epi16, _mm256_unpackhi_epi16, _mm256_unpackhi_epi32,
        _mm256_unpackhi_epi64, _mm256_unpacklo_epi16, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
    };

    use super::{
        Poly, BARRETT_V, GAMMAS_MONT, GAMMAS_MONT_QINV, INV_DEG_MONT, INV_DEG_MONT_QINV,
        INV_ZETAS_L2, INV_ZETAS_L2_QINV, INV_ZETAS_L4, INV_ZETAS_L4_QINV, INV_ZETAS_L8,
        INV_ZETAS_L8_QINV, INV_ZETAS_MONT, INV_ZETAS_MONT_QINV, N, QINV, Q_I16, R2_MOD_Q,
        R2_MOD_Q_QINV, ZETAS_L2, ZETAS_L2_QINV, ZETAS_L4, ZETAS_L4_QINV, ZETAS_L8, ZETAS_L8_QINV,
        ZETAS_MONT, ZETAS_MONT_QINV,
    };

    #[target_feature(enable = "avx2")]
    #[inline]
    fn load_i16x16_u16(slice: &[u16]) -> __m256i {
        debug_assert!(slice.len() >= 16);
        // SAFETY: callers pass slices of `>= 16` `u16`s (32 bytes) and `_mm256_loadu_si256` supports unaligned loads.
        unsafe { _mm256_loadu_si256(slice.as_ptr().cast::<__m256i>()) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn load_i16x16(slice: &[i16]) -> __m256i {
        debug_assert!(slice.len() >= 16);
        // SAFETY: callers pass slices of `>= 16` `i16`s (32 bytes) and `_mm256_loadu_si256` supports unaligned loads.
        unsafe { _mm256_loadu_si256(slice.as_ptr().cast::<__m256i>()) }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn store_i16x16_u16(slice: &mut [u16], v: __m256i) {
        debug_assert!(slice.len() >= 16);
        // SAFETY: callers pass mutable slices of `>= 16` `u16`s (32 bytes) and `_mm256_storeu_si256` supports unaligned stores.
        unsafe { _mm256_storeu_si256(slice.as_mut_ptr().cast::<__m256i>(), v) }
    }

    /// Computes `a * z * 2^{-16} mod q` with precomputed `(z, z * QINV mod 2^16)`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn fqmul_precomp(a: __m256i, z: __m256i, z_qinv: __m256i, q: __m256i) -> __m256i {
        let hi = _mm256_mulhi_epi16(a, z);
        let m = _mm256_mullo_epi16(a, z_qinv);
        let mq = _mm256_mulhi_epi16(m, q);
        _mm256_sub_epi16(hi, mq)
    }

    /// Computes `a * b * 2^{-16} mod q` for general vectors `a, b` (`|b| <= 3328`).
    #[target_feature(enable = "avx2")]
    #[inline]
    fn fqmul_dyn(a: __m256i, b: __m256i, qinv: __m256i, q: __m256i) -> __m256i {
        let hi = _mm256_mulhi_epi16(a, b);
        let lo = _mm256_mullo_epi16(a, b);
        let m = _mm256_mullo_epi16(lo, qinv);
        let mq = _mm256_mulhi_epi16(m, q);
        _mm256_sub_epi16(hi, mq)
    }

    /// Reduces any `a: i16` into `[-1665, 1665] ⊂ (-Q, Q)`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn barrett_reduce(a: __m256i, v: __m256i, half: __m256i, q: __m256i) -> __m256i {
        let t = _mm256_srai_epi16::<10>(_mm256_add_epi16(_mm256_mulhi_epi16(a, v), half));
        _mm256_sub_epi16(a, _mm256_mullo_epi16(t, q))
    }

    /// Maps `r ∈ (-Q, Q)` branchlessly into `[0, Q)`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn cond_add_q(r: __m256i, q: __m256i) -> __m256i {
        let mask = _mm256_srai_epi16::<15>(r);
        _mm256_add_epi16(r, _mm256_and_si256(mask, q))
    }

    /// Maps any `a: i16` branchlessly into `[0, Q)`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn to_canonical(a: __m256i, v: __m256i, half: __m256i, q: __m256i) -> __m256i {
        cond_add_q(barrett_reduce(a, v, half, q), q)
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn ntt(f: &mut Poly) {
        let q = _mm256_set1_epi16(Q_I16);
        let v = _mm256_set1_epi16(BARRETT_V);
        let half = _mm256_set1_epi16(512);

        // Outer layers: len = 128, 64, 32, 16 (each butterfly spans >= 16 lanes).
        let mut k = 1usize;
        let mut len = N / 2;
        while len >= 16 {
            let mut start = 0usize;
            while start < N {
                let z = _mm256_set1_epi16(ZETAS_MONT[k]);
                let z_qinv = _mm256_set1_epi16(ZETAS_MONT_QINV[k]);
                k += 1;

                let mut j = start;
                while j < start + len {
                    let lo = load_i16x16_u16(&f[j..j + 16]);
                    let hi = load_i16x16_u16(&f[j + len..j + len + 16]);
                    let t = fqmul_precomp(hi, z, z_qinv, q);
                    store_i16x16_u16(&mut f[j..j + 16], _mm256_add_epi16(lo, t));
                    store_i16x16_u16(&mut f[j + len..j + len + 16], _mm256_sub_epi16(lo, t));
                    j += 16;
                }
                start += 2 * len;
            }
            len /= 2;
        }

        // Inner layers (len = 8, 4, 2) fused with canonical reduction,
        // processing 32 coefficients (two 16-lane vectors) per iteration.
        for blk in 0..8 {
            let off = 32 * blk;
            let v0 = load_i16x16_u16(&f[off..off + 16]);
            let v1 = load_i16x16_u16(&f[off + 16..off + 32]);

            // Layer len = 8.
            let lo8 = _mm256_permute2x128_si256::<0x20>(v0, v1);
            let hi8 = _mm256_permute2x128_si256::<0x31>(v0, v1);
            let z8 = load_i16x16(&ZETAS_L8[16 * blk..16 * blk + 16]);
            let z8_qinv = load_i16x16(&ZETAS_L8_QINV[16 * blk..16 * blk + 16]);
            let t8 = fqmul_precomp(hi8, z8, z8_qinv, q);
            let lo8_p = _mm256_add_epi16(lo8, t8);
            let hi8_p = _mm256_sub_epi16(lo8, t8);

            // Layer len = 4.
            let lo4 = _mm256_unpacklo_epi64(lo8_p, hi8_p);
            let hi4 = _mm256_unpackhi_epi64(lo8_p, hi8_p);
            let z4 = load_i16x16(&ZETAS_L4[16 * blk..16 * blk + 16]);
            let z4_qinv = load_i16x16(&ZETAS_L4_QINV[16 * blk..16 * blk + 16]);
            let t4 = fqmul_precomp(hi4, z4, z4_qinv, q);
            let lo4_p = _mm256_add_epi16(lo4, t4);
            let hi4_p = _mm256_sub_epi16(lo4, t4);

            // Layer len = 2.
            let p0 = _mm256_unpacklo_epi32(lo4_p, hi4_p);
            let p1 = _mm256_unpackhi_epi32(lo4_p, hi4_p);
            let lo2 = _mm256_unpacklo_epi64(p0, p1);
            let hi2 = _mm256_unpackhi_epi64(p0, p1);
            let z2 = load_i16x16(&ZETAS_L2[16 * blk..16 * blk + 16]);
            let z2_qinv = load_i16x16(&ZETAS_L2_QINV[16 * blk..16 * blk + 16]);
            let t2 = fqmul_precomp(hi2, z2, z2_qinv, q);
            let lo2_out = to_canonical(_mm256_add_epi16(lo2, t2), v, half, q);
            let hi2_out = to_canonical(_mm256_sub_epi16(lo2, t2), v, half, q);

            let u0 = _mm256_unpacklo_epi32(lo2_out, hi2_out);
            let u1 = _mm256_unpackhi_epi32(lo2_out, hi2_out);
            store_i16x16_u16(
                &mut f[off..off + 16],
                _mm256_permute2x128_si256::<0x20>(u0, u1),
            );
            store_i16x16_u16(
                &mut f[off + 16..off + 32],
                _mm256_permute2x128_si256::<0x31>(u0, u1),
            );
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn intt(f: &mut Poly) {
        let q = _mm256_set1_epi16(Q_I16);
        let v = _mm256_set1_epi16(BARRETT_V);
        let half = _mm256_set1_epi16(512);

        // Inner layers (offset = 2, 4, 8) with Barrett reduction after offset = 8.
        for blk in 0..8 {
            let off = 32 * blk;
            let v0 = load_i16x16_u16(&f[off..off + 16]);
            let v1 = load_i16x16_u16(&f[off + 16..off + 32]);

            let u0 = _mm256_permute2x128_si256::<0x20>(v0, v1);
            let u1 = _mm256_permute2x128_si256::<0x31>(v0, v1);
            let u0_s = _mm256_shuffle_epi32::<0xD8>(u0);
            let u1_s = _mm256_shuffle_epi32::<0xD8>(u1);

            // Layer offset = 2:
            let lo2 = _mm256_unpacklo_epi64(u0_s, u1_s);
            let hi2 = _mm256_unpackhi_epi64(u0_s, u1_s);
            let iz2 = load_i16x16(&INV_ZETAS_L2[16 * blk..16 * blk + 16]);
            let iz2_qinv = load_i16x16(&INV_ZETAS_L2_QINV[16 * blk..16 * blk + 16]);
            let lo2_p = _mm256_add_epi16(lo2, hi2);
            let hi2_p = fqmul_precomp(_mm256_sub_epi16(lo2, hi2), iz2, iz2_qinv, q);

            // Layer offset = 4:
            let p0 = _mm256_unpacklo_epi32(lo2_p, hi2_p);
            let p1 = _mm256_unpackhi_epi32(lo2_p, hi2_p);
            let lo4 = _mm256_unpacklo_epi64(p0, p1);
            let hi4 = _mm256_unpackhi_epi64(p0, p1);
            let iz4 = load_i16x16(&INV_ZETAS_L4[16 * blk..16 * blk + 16]);
            let iz4_qinv = load_i16x16(&INV_ZETAS_L4_QINV[16 * blk..16 * blk + 16]);
            let lo4_p = _mm256_add_epi16(lo4, hi4);
            let hi4_p = fqmul_precomp(_mm256_sub_epi16(lo4, hi4), iz4, iz4_qinv, q);

            // Layer offset = 8 + Barrett reduction:
            let lo8 = _mm256_unpacklo_epi64(lo4_p, hi4_p);
            let hi8 = _mm256_unpackhi_epi64(lo4_p, hi4_p);
            let iz8 = load_i16x16(&INV_ZETAS_L8[16 * blk..16 * blk + 16]);
            let iz8_qinv = load_i16x16(&INV_ZETAS_L8_QINV[16 * blk..16 * blk + 16]);
            let lo8_p = barrett_reduce(_mm256_add_epi16(lo8, hi8), v, half, q);
            let hi8_p = barrett_reduce(
                fqmul_precomp(_mm256_sub_epi16(lo8, hi8), iz8, iz8_qinv, q),
                v,
                half,
                q,
            );

            store_i16x16_u16(
                &mut f[off..off + 16],
                _mm256_permute2x128_si256::<0x20>(lo8_p, hi8_p),
            );
            store_i16x16_u16(
                &mut f[off + 16..off + 32],
                _mm256_permute2x128_si256::<0x31>(lo8_p, hi8_p),
            );
        }

        // Outer layers: offset = 16, 32, 64, 128.
        let mut ri = 112usize;
        let mut offset = 16usize;
        while offset < N {
            let mut start = 0usize;
            while start < N {
                let z = _mm256_set1_epi16(INV_ZETAS_MONT[ri]);
                let z_qinv = _mm256_set1_epi16(INV_ZETAS_MONT_QINV[ri]);
                ri += 1;

                let mut j = start;
                while j < start + offset {
                    let even = load_i16x16_u16(&f[j..j + 16]);
                    let odd = load_i16x16_u16(&f[j + offset..j + offset + 16]);
                    store_i16x16_u16(&mut f[j..j + 16], _mm256_add_epi16(even, odd));
                    store_i16x16_u16(
                        &mut f[j + offset..j + offset + 16],
                        fqmul_precomp(_mm256_sub_epi16(even, odd), z, z_qinv, q),
                    );
                    j += 16;
                }
                start += 2 * offset;
            }
            offset *= 2;
        }

        // Final scaling by 128^{-1} mod q + canonical [0, Q).
        let inv_deg = _mm256_set1_epi16(INV_DEG_MONT);
        let inv_deg_qinv = _mm256_set1_epi16(INV_DEG_MONT_QINV);
        let mut i = 0usize;
        while i < N {
            let x = load_i16x16_u16(&f[i..i + 16]);
            let scaled = fqmul_precomp(x, inv_deg, inv_deg_qinv, q);
            store_i16x16_u16(&mut f[i..i + 16], cond_add_q(scaled, q));
            i += 16;
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn mul_pointwise(a: &Poly, b: &Poly) -> Poly {
        let mut out = [0u16; N];

        let q = _mm256_set1_epi16(Q_I16);
        let qinv = _mm256_set1_epi16(QINV);
        let v = _mm256_set1_epi16(BARRETT_V);
        let half = _mm256_set1_epi16(512);
        let r2 = _mm256_set1_epi16(R2_MOD_Q);
        let r2_qinv = _mm256_set1_epi16(R2_MOD_Q_QINV);

        let deint = _mm256_setr_epi8(
            0, 1, 4, 5, 8, 9, 12, 13, 2, 3, 6, 7, 10, 11, 14, 15, 0, 1, 4, 5, 8, 9, 12, 13, 2, 3,
            6, 7, 10, 11, 14, 15,
        );

        for blk in 0..8 {
            let off = 32 * blk;
            let a_v0 = _mm256_shuffle_epi8(load_i16x16_u16(&a[off..off + 16]), deint);
            let a_v1 = _mm256_shuffle_epi8(load_i16x16_u16(&a[off + 16..off + 32]), deint);
            let b_v0 = _mm256_shuffle_epi8(load_i16x16_u16(&b[off..off + 16]), deint);
            let b_v1 = _mm256_shuffle_epi8(load_i16x16_u16(&b[off + 16..off + 32]), deint);

            let a0 = _mm256_permute4x64_epi64::<0xD8>(_mm256_unpacklo_epi64(a_v0, a_v1));
            let a1 = _mm256_permute4x64_epi64::<0xD8>(_mm256_unpackhi_epi64(a_v0, a_v1));
            let b0 = _mm256_permute4x64_epi64::<0xD8>(_mm256_unpacklo_epi64(b_v0, b_v1));
            let b1 = _mm256_permute4x64_epi64::<0xD8>(_mm256_unpackhi_epi64(b_v0, b_v1));

            let b0_m = fqmul_precomp(b0, r2, r2_qinv, q);
            let b1_m = fqmul_precomp(b1, r2, r2_qinv, q);

            let g = load_i16x16(&GAMMAS_MONT[16 * blk..16 * blk + 16]);
            let g_qinv = load_i16x16(&GAMMAS_MONT_QINV[16 * blk..16 * blk + 16]);

            let a0b0 = fqmul_dyn(a0, b0_m, qinv, q);
            let a1b1 = fqmul_dyn(a1, b1_m, qinv, q);
            let a1b1g = fqmul_precomp(a1b1, g, g_qinv, q);
            let c0 = to_canonical(_mm256_add_epi16(a0b0, a1b1g), v, half, q);

            let a0b1 = fqmul_dyn(a0, b1_m, qinv, q);
            let a1b0 = fqmul_dyn(a1, b0_m, qinv, q);
            let c1 = to_canonical(_mm256_add_epi16(a0b1, a1b0), v, half, q);

            let ce = _mm256_permute4x64_epi64::<0xD8>(c0);
            let co = _mm256_permute4x64_epi64::<0xD8>(c1);
            store_i16x16_u16(&mut out[off..off + 16], _mm256_unpacklo_epi16(ce, co));
            store_i16x16_u16(&mut out[off + 16..off + 32], _mm256_unpackhi_epi16(ce, co));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml_kem::ntt::{intt_scalar, mul_pointwise_scalar, ntt_scalar};

    fn require_supported() -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            assert!(supported(), "Apple Silicon must support NEON ML-KEM NTT");
            true
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        {
            supported()
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn apple_silicon_supports_neon_ml_kem_ntt() {
        assert!(supported(), "Apple Silicon must support NEON ML-KEM NTT");
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn neon_to_canonical_exhaustive_all_i16() {
        if !require_supported() {
            return;
        }
        use core::arch::aarch64::{vdupq_n_s16, vld1q_s16, vst1q_s16};
        #[target_feature(enable = "neon")]
        fn check_all() {
            let q = vdupq_n_s16(Q_I16);
            let v = vdupq_n_s16(BARRETT_V);
            let mut val = i16::MIN as i32;
            while val <= i16::MAX as i32 {
                let mut inp = [0i16; 8];
                for j in 0..8 {
                    inp[j] = (val + j as i32) as i16;
                }
                // SAFETY: `inp` and `out` are valid 8-element `i16` stack arrays.
                let out = unsafe {
                    let out_v = aarch64_neon::to_canonical(vld1q_s16(inp.as_ptr()), v, q);
                    let mut out = [0i16; 8];
                    vst1q_s16(out.as_mut_ptr(), out_v);
                    out
                };
                for j in 0..8 {
                    let expected = (inp[j] as i32).rem_euclid(Q as i32) as i16;
                    assert_eq!(out[j], expected, "to_canonical({})", inp[j]);
                    assert!((0..Q_I16).contains(&out[j]));
                }
                val += 8;
            }
        }
        // SAFETY: `require_supported()` verified little-endian layout and NEON.
        unsafe {
            check_all();
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_to_canonical_exhaustive_all_i16() {
        if !require_supported() {
            return;
        }
        use core::arch::x86_64::{
            __m256i, _mm256_loadu_si256, _mm256_set1_epi16, _mm256_storeu_si256,
        };
        #[target_feature(enable = "avx2")]
        fn check_all() {
            let q = _mm256_set1_epi16(Q_I16);
            let v = _mm256_set1_epi16(BARRETT_V);
            let half = _mm256_set1_epi16(512);
            let mut val = i16::MIN as i32;
            while val <= i16::MAX as i32 {
                let mut inp = [0i16; 16];
                for j in 0..16 {
                    inp[j] = (val + j as i32) as i16;
                }
                // SAFETY: `inp` and `out` are valid 16-element `i16` stack arrays.
                let out = unsafe {
                    let out_v = x86_64_avx2::to_canonical(
                        _mm256_loadu_si256(inp.as_ptr().cast::<__m256i>()),
                        v,
                        half,
                        q,
                    );
                    let mut out = [0i16; 16];
                    _mm256_storeu_si256(out.as_mut_ptr().cast::<__m256i>(), out_v);
                    out
                };
                for j in 0..16 {
                    let expected = (inp[j] as i32).rem_euclid(Q as i32) as i16;
                    assert_eq!(out[j], expected, "to_canonical({})", inp[j]);
                    assert!((0..Q_I16).contains(&out[j]));
                }
                val += 16;
            }
        }
        // SAFETY: `require_supported()` verified AVX2.
        unsafe {
            check_all();
        }
    }

    fn edge_and_prng_polys() -> alloc::vec::Vec<Poly> {
        let mut polys = alloc::vec![
            [0u16; N],
            [Q - 1; N],
            [1u16; N],
            [Q / 2; N],
            [208u16; N],
            [Q - 208; N],
        ];

        let mut alt1 = [0u16; N];
        let mut alt2 = [0u16; N];
        for i in 0..N {
            alt1[i] = if i % 2 == 0 { 0 } else { Q - 1 };
            alt2[i] = if i % 2 == 0 { Q - 1 } else { 0 };
        }
        polys.push(alt1);
        polys.push(alt2);

        for idx in [0usize, 1, 2, 3, 4, 7, 8, 15, 16, 31, 64, 127, 128, 255] {
            let mut imp = [0u16; N];
            imp[idx] = 1;
            polys.push(imp);
            let mut imp_max = [0u16; N];
            imp_max[idx] = Q - 1;
            polys.push(imp_max);
        }

        let mut state: u64 = 0x1234_5678_9abc_def0;
        for _ in 0..64 {
            let mut p = [0u16; N];
            for c in &mut p {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *c = ((state >> 32) % Q as u64) as u16;
            }
            polys.push(p);
        }

        polys
    }

    #[test]
    fn intrinsics_ntt_intt_and_mul_pointwise_match_scalar_bit_for_bit() {
        if !require_supported() {
            return;
        }
        let polys = edge_and_prng_polys();

        for (idx, &poly) in polys.iter().enumerate() {
            let mut hw_f = poly;
            let mut sw_f = poly;
            ntt(&mut hw_f);
            ntt_scalar(&mut sw_f);
            assert!(
                hw_f.iter().all(|&c| c < Q),
                "ntt coeff out of [0, Q) poly={idx}"
            );
            assert_eq!(hw_f, sw_f, "ntt mismatch poly={idx}");

            let mut hw_i = poly;
            let mut sw_i = poly;
            intt(&mut hw_i);
            intt_scalar(&mut sw_i);
            assert!(
                hw_i.iter().all(|&c| c < Q),
                "intt coeff out of [0, Q) poly={idx}"
            );
            assert_eq!(hw_i, sw_i, "intt mismatch poly={idx}");

            let mut rt = hw_f;
            intt(&mut rt);
            assert_eq!(rt, poly, "ntt/intt roundtrip poly={idx}");
        }

        for i in 0..polys.len() {
            let a = &polys[i];
            for b in [a, &polys[(i * 7 + 1) % polys.len()]] {
                let hw = mul_pointwise(a, b);
                let sw = mul_pointwise_scalar(a, b);
                assert!(
                    hw.iter().all(|&c| c < Q),
                    "mul_pointwise coeff out of [0, Q) pair={i}"
                );
                assert_eq!(hw, sw, "mul_pointwise mismatch pair={i}");
            }
        }
    }
}
