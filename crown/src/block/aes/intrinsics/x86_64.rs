//! x86_64 AES-NI (`core::arch::x86_64`) hardware acceleration.

use core::arch::x86_64::{
    __m128i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128, _mm_aesenclast_si128,
    _mm_aesimc_si128, _mm_cvtsi128_si32, _mm_loadu_si128, _mm_set1_epi32, _mm_setzero_si128,
    _mm_storeu_si128, _mm_xor_si128,
};
use zeroize::Zeroize;

use super::AesIntrinsicsKey;
use crate::block::aes::POWX;

#[inline]
pub(super) fn supported() -> bool {
    #[cfg(feature = "std")]
    {
        std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(all(target_feature = "aes", target_feature = "sse2"))
    }
}

/// Constant-time hardware `SubWord` on a big-endian FIPS-197 key schedule word.
///
/// Replicates `[b0, b1, b2, b3]` into all four AES state columns so `ShiftRows`
/// is the identity, leaving `[S(b0), S(b1), S(b2), S(b3)]` in every lane after
/// `_mm_aesenclast_si128(v, 0)`.
#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn sub_word(w: u32) -> u32 {
    let raw = u32::from_ne_bytes(w.to_be_bytes());
    let dup = _mm_set1_epi32(raw as i32);
    let sub = _mm_aesenclast_si128(dup, _mm_setzero_si128());
    let out = _mm_cvtsi128_si32(sub) as u32;
    u32::from_be_bytes(out.to_ne_bytes())
}

#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn expand_key(key: &[u8]) -> AesIntrinsicsKey {
    let nk = key.len() / 4;
    let rounds = nk + 6;
    let total_words = (rounds + 1) * 4;
    let mut words = [0u32; 60];

    for j in 0..nk {
        words[j] = u32::from_be_bytes([key[4 * j], key[4 * j + 1], key[4 * j + 2], key[4 * j + 3]]);
    }

    let mut i = nk;
    while i < total_words {
        let mut t = words[i - 1];
        if i.is_multiple_of(nk) {
            t = sub_word(t.rotate_left(8)) ^ ((POWX[i / nk - 1] as u32) << 24);
        } else if nk > 6 && i % nk == 4 {
            t = sub_word(t);
        }
        words[i] = words[i - nk] ^ t;
        i += 1;
    }

    let mut out = AesIntrinsicsKey {
        enc: [[0u8; 16]; 15],
        dec: [[0u8; 16]; 15],
        rounds: rounds as u8,
    };

    for r in 0..=rounds {
        out.enc[r][0..4].copy_from_slice(&words[4 * r].to_be_bytes());
        out.enc[r][4..8].copy_from_slice(&words[4 * r + 1].to_be_bytes());
        out.enc[r][8..12].copy_from_slice(&words[4 * r + 2].to_be_bytes());
        out.enc[r][12..16].copy_from_slice(&words[4 * r + 3].to_be_bytes());
    }

    // Equivalent Inverse Cipher schedule (FIPS 197 §5.3.5).
    out.dec[0] = out.enc[rounds];
    for r in 1..rounds {
        let rk = _mm_loadu_si128(out.enc[rounds - r].as_ptr().cast::<__m128i>());
        let drk = _mm_aesimc_si128(rk);
        _mm_storeu_si128(out.dec[r].as_mut_ptr().cast::<__m128i>(), drk);
    }
    out.dec[rounds] = out.enc[0];

    words.zeroize();
    out
}

#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn load_rk(keys: &[[u8; 16]; 15], idx: usize) -> __m128i {
    _mm_loadu_si128(keys[idx].as_ptr().cast::<__m128i>())
}

#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn encrypt_1x(keys: &[[u8; 16]; 15], rounds: usize, s: __m128i) -> __m128i {
    let mut s = _mm_xor_si128(s, load_rk(keys, 0));
    for r in 1..rounds {
        s = _mm_aesenc_si128(s, load_rk(keys, r));
    }
    _mm_aesenclast_si128(s, load_rk(keys, rounds))
}

#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn decrypt_1x(keys: &[[u8; 16]; 15], rounds: usize, s: __m128i) -> __m128i {
    let mut s = _mm_xor_si128(s, load_rk(keys, 0));
    for r in 1..rounds {
        s = _mm_aesdec_si128(s, load_rk(keys, r));
    }
    _mm_aesdeclast_si128(s, load_rk(keys, rounds))
}

#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn encrypt_4x(
    keys: &[[u8; 16]; 15],
    rounds: usize,
    s0: __m128i,
    s1: __m128i,
    s2: __m128i,
    s3: __m128i,
) -> (__m128i, __m128i, __m128i, __m128i) {
    let k0 = load_rk(keys, 0);
    let mut s0 = _mm_xor_si128(s0, k0);
    let mut s1 = _mm_xor_si128(s1, k0);
    let mut s2 = _mm_xor_si128(s2, k0);
    let mut s3 = _mm_xor_si128(s3, k0);
    for r in 1..rounds {
        let kr = load_rk(keys, r);
        s0 = _mm_aesenc_si128(s0, kr);
        s1 = _mm_aesenc_si128(s1, kr);
        s2 = _mm_aesenc_si128(s2, kr);
        s3 = _mm_aesenc_si128(s3, kr);
    }
    let kl = load_rk(keys, rounds);
    (
        _mm_aesenclast_si128(s0, kl),
        _mm_aesenclast_si128(s1, kl),
        _mm_aesenclast_si128(s2, kl),
        _mm_aesenclast_si128(s3, kl),
    )
}

#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn decrypt_4x(
    keys: &[[u8; 16]; 15],
    rounds: usize,
    s0: __m128i,
    s1: __m128i,
    s2: __m128i,
    s3: __m128i,
) -> (__m128i, __m128i, __m128i, __m128i) {
    let k0 = load_rk(keys, 0);
    let mut s0 = _mm_xor_si128(s0, k0);
    let mut s1 = _mm_xor_si128(s1, k0);
    let mut s2 = _mm_xor_si128(s2, k0);
    let mut s3 = _mm_xor_si128(s3, k0);
    for r in 1..rounds {
        let kr = load_rk(keys, r);
        s0 = _mm_aesdec_si128(s0, kr);
        s1 = _mm_aesdec_si128(s1, kr);
        s2 = _mm_aesdec_si128(s2, kr);
        s3 = _mm_aesdec_si128(s3, kr);
    }
    let kl = load_rk(keys, rounds);
    (
        _mm_aesdeclast_si128(s0, kl),
        _mm_aesdeclast_si128(s1, kl),
        _mm_aesdeclast_si128(s2, kl),
        _mm_aesdeclast_si128(s3, kl),
    )
}

#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn encrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    let rounds = key.rounds as usize;
    let s = _mm_loadu_si128(inout.as_ptr().cast::<__m128i>());
    let out = encrypt_1x(&key.enc, rounds, s);
    _mm_storeu_si128(inout.as_mut_ptr().cast::<__m128i>(), out);
}

#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn decrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    let rounds = key.rounds as usize;
    let s = _mm_loadu_si128(inout.as_ptr().cast::<__m128i>());
    let out = decrypt_1x(&key.dec, rounds, s);
    _mm_storeu_si128(inout.as_mut_ptr().cast::<__m128i>(), out);
}

#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn ecb_crypt(key: &AesIntrinsicsKey, inout: &mut [u8], enc: bool) {
    let rounds = key.rounds as usize;
    let (chunks, rem) = inout.as_chunks_mut::<64>();
    if enc {
        for chunk in chunks {
            let p = chunk.as_mut_ptr();
            let (s0, s1, s2, s3) = encrypt_4x(
                &key.enc,
                rounds,
                _mm_loadu_si128(p.cast::<__m128i>()),
                _mm_loadu_si128(p.add(16).cast::<__m128i>()),
                _mm_loadu_si128(p.add(32).cast::<__m128i>()),
                _mm_loadu_si128(p.add(48).cast::<__m128i>()),
            );
            _mm_storeu_si128(p.cast::<__m128i>(), s0);
            _mm_storeu_si128(p.add(16).cast::<__m128i>(), s1);
            _mm_storeu_si128(p.add(32).cast::<__m128i>(), s2);
            _mm_storeu_si128(p.add(48).cast::<__m128i>(), s3);
        }
        for blk in rem.as_chunks_mut::<16>().0 {
            let s = encrypt_1x(
                &key.enc,
                rounds,
                _mm_loadu_si128(blk.as_ptr().cast::<__m128i>()),
            );
            _mm_storeu_si128(blk.as_mut_ptr().cast::<__m128i>(), s);
        }
    } else {
        for chunk in chunks {
            let p = chunk.as_mut_ptr();
            let (s0, s1, s2, s3) = decrypt_4x(
                &key.dec,
                rounds,
                _mm_loadu_si128(p.cast::<__m128i>()),
                _mm_loadu_si128(p.add(16).cast::<__m128i>()),
                _mm_loadu_si128(p.add(32).cast::<__m128i>()),
                _mm_loadu_si128(p.add(48).cast::<__m128i>()),
            );
            _mm_storeu_si128(p.cast::<__m128i>(), s0);
            _mm_storeu_si128(p.add(16).cast::<__m128i>(), s1);
            _mm_storeu_si128(p.add(32).cast::<__m128i>(), s2);
            _mm_storeu_si128(p.add(48).cast::<__m128i>(), s3);
        }
        for blk in rem.as_chunks_mut::<16>().0 {
            let s = decrypt_1x(
                &key.dec,
                rounds,
                _mm_loadu_si128(blk.as_ptr().cast::<__m128i>()),
            );
            _mm_storeu_si128(blk.as_mut_ptr().cast::<__m128i>(), s);
        }
    }
}

#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn cbc_crypt(
    key: &AesIntrinsicsKey,
    inout: &mut [u8],
    iv: &mut [u8; 16],
    enc: bool,
) {
    let rounds = key.rounds as usize;
    let mut prev = _mm_loadu_si128(iv.as_ptr().cast::<__m128i>());

    if enc {
        for blk in inout.as_chunks_mut::<16>().0 {
            let pt = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
            prev = encrypt_1x(&key.enc, rounds, _mm_xor_si128(pt, prev));
            _mm_storeu_si128(blk.as_mut_ptr().cast::<__m128i>(), prev);
        }
    } else {
        let (chunks, rem) = inout.as_chunks_mut::<64>();
        for chunk in chunks {
            let p = chunk.as_mut_ptr();
            let c0 = _mm_loadu_si128(p.cast::<__m128i>());
            let c1 = _mm_loadu_si128(p.add(16).cast::<__m128i>());
            let c2 = _mm_loadu_si128(p.add(32).cast::<__m128i>());
            let c3 = _mm_loadu_si128(p.add(48).cast::<__m128i>());
            let (d0, d1, d2, d3) = decrypt_4x(&key.dec, rounds, c0, c1, c2, c3);
            _mm_storeu_si128(p.cast::<__m128i>(), _mm_xor_si128(d0, prev));
            _mm_storeu_si128(p.add(16).cast::<__m128i>(), _mm_xor_si128(d1, c0));
            _mm_storeu_si128(p.add(32).cast::<__m128i>(), _mm_xor_si128(d2, c1));
            _mm_storeu_si128(p.add(48).cast::<__m128i>(), _mm_xor_si128(d3, c2));
            prev = c3;
        }
        for blk in rem.as_chunks_mut::<16>().0 {
            let ct = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
            let pt = _mm_xor_si128(decrypt_1x(&key.dec, rounds, ct), prev);
            _mm_storeu_si128(blk.as_mut_ptr().cast::<__m128i>(), pt);
            prev = ct;
        }
    }

    _mm_storeu_si128(iv.as_mut_ptr().cast::<__m128i>(), prev);
}

#[cfg(any(feature = "alloc", test))]
#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn ctr_xor_blocks(
    key: &AesIntrinsicsKey,
    inout: &mut [u8],
    mut ivlo: u64,
    mut ivhi: u64,
) {
    use super::{add128, counter_block};

    let rounds = key.rounds as usize;
    let (chunks, mut rem) = inout.as_chunks_mut::<64>();
    for chunk in chunks {
        let b0 = counter_block(ivlo, ivhi);
        (ivlo, ivhi) = add128(ivlo, ivhi, 1);
        let b1 = counter_block(ivlo, ivhi);
        (ivlo, ivhi) = add128(ivlo, ivhi, 1);
        let b2 = counter_block(ivlo, ivhi);
        (ivlo, ivhi) = add128(ivlo, ivhi, 1);
        let b3 = counter_block(ivlo, ivhi);
        (ivlo, ivhi) = add128(ivlo, ivhi, 1);

        let (k0, k1, k2, k3) = encrypt_4x(
            &key.enc,
            rounds,
            _mm_loadu_si128(b0.as_ptr().cast::<__m128i>()),
            _mm_loadu_si128(b1.as_ptr().cast::<__m128i>()),
            _mm_loadu_si128(b2.as_ptr().cast::<__m128i>()),
            _mm_loadu_si128(b3.as_ptr().cast::<__m128i>()),
        );
        let p = chunk.as_mut_ptr();
        _mm_storeu_si128(
            p.cast::<__m128i>(),
            _mm_xor_si128(_mm_loadu_si128(p.cast::<__m128i>()), k0),
        );
        _mm_storeu_si128(
            p.add(16).cast::<__m128i>(),
            _mm_xor_si128(_mm_loadu_si128(p.add(16).cast::<__m128i>()), k1),
        );
        _mm_storeu_si128(
            p.add(32).cast::<__m128i>(),
            _mm_xor_si128(_mm_loadu_si128(p.add(32).cast::<__m128i>()), k2),
        );
        _mm_storeu_si128(
            p.add(48).cast::<__m128i>(),
            _mm_xor_si128(_mm_loadu_si128(p.add(48).cast::<__m128i>()), k3),
        );
    }

    while rem.len() >= 16 {
        let blk = counter_block(ivlo, ivhi);
        (ivlo, ivhi) = add128(ivlo, ivhi, 1);
        let ks = encrypt_1x(
            &key.enc,
            rounds,
            _mm_loadu_si128(blk.as_ptr().cast::<__m128i>()),
        );
        let p = rem.as_mut_ptr();
        _mm_storeu_si128(
            p.cast::<__m128i>(),
            _mm_xor_si128(_mm_loadu_si128(p.cast::<__m128i>()), ks),
        );
        rem = &mut rem[16..];
    }

    if !rem.is_empty() {
        let blk = counter_block(ivlo, ivhi);
        let ks = encrypt_1x(
            &key.enc,
            rounds,
            _mm_loadu_si128(blk.as_ptr().cast::<__m128i>()),
        );
        let mut mask = [0u8; 16];
        _mm_storeu_si128(mask.as_mut_ptr().cast::<__m128i>(), ks);
        for (dst, &m) in rem.iter_mut().zip(mask.iter()) {
            *dst ^= m;
        }
        mask.zeroize();
    }
}
