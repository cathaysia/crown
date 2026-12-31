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

#[target_feature(enable = "aes,sse2")]
#[inline]
fn load_block(bytes: &[u8]) -> __m128i {
    debug_assert!(bytes.len() >= 16);
    // SAFETY: callers always pass slices with at least 16 readable bytes, and
    // `_mm_loadu_si128` supports unaligned loads.
    unsafe { _mm_loadu_si128(bytes.as_ptr().cast::<__m128i>()) }
}

#[target_feature(enable = "aes,sse2")]
#[inline]
fn store_block(bytes: &mut [u8], v: __m128i) {
    debug_assert!(bytes.len() >= 16);
    // SAFETY: callers always pass slices with at least 16 writable bytes, and
    // `_mm_storeu_si128` supports unaligned stores.
    unsafe { _mm_storeu_si128(bytes.as_mut_ptr().cast::<__m128i>(), v) }
}

/// Constant-time hardware `SubWord` on a big-endian FIPS-197 key schedule word.
///
/// Replicates `[b0, b1, b2, b3]` into all four AES state columns so `ShiftRows`
/// is the identity, leaving `[S(b0), S(b1), S(b2), S(b3)]` in every lane after
/// `_mm_aesenclast_si128(v, 0)`.
#[target_feature(enable = "aes,sse2")]
#[inline]
fn sub_word(w: u32) -> u32 {
    let raw = u32::from_ne_bytes(w.to_be_bytes());
    let dup = _mm_set1_epi32(raw as i32);
    let sub = _mm_aesenclast_si128(dup, _mm_setzero_si128());
    let out = _mm_cvtsi128_si32(sub) as u32;
    u32::from_be_bytes(out.to_ne_bytes())
}

#[target_feature(enable = "aes,sse2")]
pub(super) fn expand_key(key: &[u8]) -> AesIntrinsicsKey {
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
        let rk = load_block(&out.enc[rounds - r]);
        let drk = _mm_aesimc_si128(rk);
        store_block(&mut out.dec[r], drk);
    }
    out.dec[rounds] = out.enc[0];

    words.zeroize();
    out
}

#[target_feature(enable = "aes,sse2")]
#[inline]
fn load_rk(keys: &[[u8; 16]; 15], idx: usize) -> __m128i {
    load_block(&keys[idx])
}

#[target_feature(enable = "aes,sse2")]
#[inline]
fn encrypt_1x(keys: &[[u8; 16]; 15], rounds: usize, s: __m128i) -> __m128i {
    let mut s = _mm_xor_si128(s, load_rk(keys, 0));
    for r in 1..rounds {
        s = _mm_aesenc_si128(s, load_rk(keys, r));
    }
    _mm_aesenclast_si128(s, load_rk(keys, rounds))
}

#[target_feature(enable = "aes,sse2")]
#[inline]
fn decrypt_1x(keys: &[[u8; 16]; 15], rounds: usize, s: __m128i) -> __m128i {
    let mut s = _mm_xor_si128(s, load_rk(keys, 0));
    for r in 1..rounds {
        s = _mm_aesdec_si128(s, load_rk(keys, r));
    }
    _mm_aesdeclast_si128(s, load_rk(keys, rounds))
}

#[target_feature(enable = "aes,sse2")]
#[inline]
fn encrypt_4x(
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
fn decrypt_4x(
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
pub(super) fn encrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    let rounds = key.rounds as usize;
    let s = load_block(&inout[..16]);
    let out = encrypt_1x(&key.enc, rounds, s);
    store_block(&mut inout[..16], out);
}

#[target_feature(enable = "aes,sse2")]
pub(super) fn decrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    let rounds = key.rounds as usize;
    let s = load_block(&inout[..16]);
    let out = decrypt_1x(&key.dec, rounds, s);
    store_block(&mut inout[..16], out);
}

#[target_feature(enable = "aes,sse2")]
pub(super) fn ecb_crypt(key: &AesIntrinsicsKey, inout: &mut [u8], enc: bool) {
    let rounds = key.rounds as usize;
    let (chunks, rem) = inout.as_chunks_mut::<64>();
    if enc {
        for chunk in chunks {
            let (s0, s1, s2, s3) = encrypt_4x(
                &key.enc,
                rounds,
                load_block(&chunk[0..16]),
                load_block(&chunk[16..32]),
                load_block(&chunk[32..48]),
                load_block(&chunk[48..64]),
            );
            store_block(&mut chunk[0..16], s0);
            store_block(&mut chunk[16..32], s1);
            store_block(&mut chunk[32..48], s2);
            store_block(&mut chunk[48..64], s3);
        }
        for blk in rem.as_chunks_mut::<16>().0 {
            let s = encrypt_1x(&key.enc, rounds, load_block(blk));
            store_block(blk, s);
        }
    } else {
        for chunk in chunks {
            let (s0, s1, s2, s3) = decrypt_4x(
                &key.dec,
                rounds,
                load_block(&chunk[0..16]),
                load_block(&chunk[16..32]),
                load_block(&chunk[32..48]),
                load_block(&chunk[48..64]),
            );
            store_block(&mut chunk[0..16], s0);
            store_block(&mut chunk[16..32], s1);
            store_block(&mut chunk[32..48], s2);
            store_block(&mut chunk[48..64], s3);
        }
        for blk in rem.as_chunks_mut::<16>().0 {
            let s = decrypt_1x(&key.dec, rounds, load_block(blk));
            store_block(blk, s);
        }
    }
}

#[target_feature(enable = "aes,sse2")]
pub(super) fn cbc_crypt(key: &AesIntrinsicsKey, inout: &mut [u8], iv: &mut [u8; 16], enc: bool) {
    let rounds = key.rounds as usize;
    let mut prev = load_block(iv);

    if enc {
        for blk in inout.as_chunks_mut::<16>().0 {
            let pt = load_block(blk);
            prev = encrypt_1x(&key.enc, rounds, _mm_xor_si128(pt, prev));
            store_block(blk, prev);
        }
    } else {
        let (chunks, rem) = inout.as_chunks_mut::<64>();
        for chunk in chunks {
            let c0 = load_block(&chunk[0..16]);
            let c1 = load_block(&chunk[16..32]);
            let c2 = load_block(&chunk[32..48]);
            let c3 = load_block(&chunk[48..64]);
            let (d0, d1, d2, d3) = decrypt_4x(&key.dec, rounds, c0, c1, c2, c3);
            store_block(&mut chunk[0..16], _mm_xor_si128(d0, prev));
            store_block(&mut chunk[16..32], _mm_xor_si128(d1, c0));
            store_block(&mut chunk[32..48], _mm_xor_si128(d2, c1));
            store_block(&mut chunk[48..64], _mm_xor_si128(d3, c2));
            prev = c3;
        }
        for blk in rem.as_chunks_mut::<16>().0 {
            let ct = load_block(blk);
            let pt = _mm_xor_si128(decrypt_1x(&key.dec, rounds, ct), prev);
            store_block(blk, pt);
            prev = ct;
        }
    }

    store_block(iv, prev);
}

#[target_feature(enable = "aes,sse2")]
pub(super) fn ctr_xor_blocks(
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
            load_block(&b0),
            load_block(&b1),
            load_block(&b2),
            load_block(&b3),
        );
        let x0 = _mm_xor_si128(load_block(&chunk[0..16]), k0);
        let x1 = _mm_xor_si128(load_block(&chunk[16..32]), k1);
        let x2 = _mm_xor_si128(load_block(&chunk[32..48]), k2);
        let x3 = _mm_xor_si128(load_block(&chunk[48..64]), k3);
        store_block(&mut chunk[0..16], x0);
        store_block(&mut chunk[16..32], x1);
        store_block(&mut chunk[32..48], x2);
        store_block(&mut chunk[48..64], x3);
    }

    while rem.len() >= 16 {
        let blk = counter_block(ivlo, ivhi);
        (ivlo, ivhi) = add128(ivlo, ivhi, 1);
        let ks = encrypt_1x(&key.enc, rounds, load_block(&blk));
        let out = _mm_xor_si128(load_block(&rem[..16]), ks);
        store_block(&mut rem[..16], out);
        rem = &mut rem[16..];
    }

    if !rem.is_empty() {
        let blk = counter_block(ivlo, ivhi);
        let ks = encrypt_1x(&key.enc, rounds, load_block(&blk));
        let mut mask = [0u8; 16];
        store_block(&mut mask, ks);
        for (dst, &m) in rem.iter_mut().zip(mask.iter()) {
            *dst ^= m;
        }
        mask.zeroize();
    }
}

#[target_feature(enable = "aes,sse2")]
fn xor_store(dst: &mut [u8], ks: __m128i) {
    let x = _mm_xor_si128(load_block(dst), ks);
    store_block(dst, x);
}

#[target_feature(enable = "aes,sse2")]
fn gcm_inc32(counter: &mut [u8; 16]) {
    let next = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
        .wrapping_add(1)
        .to_be_bytes();
    counter[12..16].copy_from_slice(&next);
}

#[target_feature(enable = "aes,sse2")]
fn take_counter(counter: &mut [u8; 16]) -> __m128i {
    let block = load_block(counter);
    gcm_inc32(counter);
    block
}

#[target_feature(enable = "aes,sse2")]
fn load_enc_keys(keys: &[[u8; 16]; 15], rounds: usize) -> [__m128i; 15] {
    let mut rk = [_mm_setzero_si128(); 15];
    for i in 0..=rounds {
        rk[i] = load_block(&keys[i]);
    }
    rk
}

#[target_feature(enable = "aes,sse2")]
fn encrypt_1x_rk(rk: &[__m128i; 15], rounds: usize, s: __m128i) -> __m128i {
    let mut s = _mm_xor_si128(s, rk[0]);
    for r in 1..rounds {
        s = _mm_aesenc_si128(s, rk[r]);
    }
    _mm_aesenclast_si128(s, rk[rounds])
}

#[target_feature(enable = "aes,sse2")]
fn encrypt_4x_rk(
    rk: &[__m128i; 15],
    rounds: usize,
    s0: __m128i,
    s1: __m128i,
    s2: __m128i,
    s3: __m128i,
) -> (__m128i, __m128i, __m128i, __m128i) {
    let mut s0 = _mm_xor_si128(s0, rk[0]);
    let mut s1 = _mm_xor_si128(s1, rk[0]);
    let mut s2 = _mm_xor_si128(s2, rk[0]);
    let mut s3 = _mm_xor_si128(s3, rk[0]);
    for r in 1..rounds {
        let kr = rk[r];
        s0 = _mm_aesenc_si128(s0, kr);
        s1 = _mm_aesenc_si128(s1, kr);
        s2 = _mm_aesenc_si128(s2, kr);
        s3 = _mm_aesenc_si128(s3, kr);
    }
    let kl = rk[rounds];
    (
        _mm_aesenclast_si128(s0, kl),
        _mm_aesenclast_si128(s1, kl),
        _mm_aesenclast_si128(s2, kl),
        _mm_aesenclast_si128(s3, kl),
    )
}

/// AES-CTR with a 32-bit big-endian counter (GCM, not the 128-bit `ctr` mode).
///
/// Round keys are loaded once into XMM registers. 128-byte chunks encrypt
/// eight blocks and 64-byte chunks encrypt four.
#[target_feature(enable = "aes,sse2")]
pub(super) fn gcm_ctr32_xor(key: &AesIntrinsicsKey, inout: &mut [u8], counter: &mut [u8; 16]) {
    let rounds = key.rounds as usize;
    let mut rk = load_enc_keys(&key.enc, rounds);
    let mut offset = 0;

    while offset + 128 <= inout.len() {
        let (k0, k1, k2, k3) = encrypt_4x_rk(
            &rk,
            rounds,
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
        );
        let (k4, k5, k6, k7) = encrypt_4x_rk(
            &rk,
            rounds,
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
        );
        let chunk = &mut inout[offset..offset + 128];
        xor_store(&mut chunk[0..16], k0);
        xor_store(&mut chunk[16..32], k1);
        xor_store(&mut chunk[32..48], k2);
        xor_store(&mut chunk[48..64], k3);
        xor_store(&mut chunk[64..80], k4);
        xor_store(&mut chunk[80..96], k5);
        xor_store(&mut chunk[96..112], k6);
        xor_store(&mut chunk[112..128], k7);
        offset += 128;
    }

    while offset + 64 <= inout.len() {
        let (k0, k1, k2, k3) = encrypt_4x_rk(
            &rk,
            rounds,
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
        );
        let chunk = &mut inout[offset..offset + 64];
        xor_store(&mut chunk[0..16], k0);
        xor_store(&mut chunk[16..32], k1);
        xor_store(&mut chunk[32..48], k2);
        xor_store(&mut chunk[48..64], k3);
        offset += 64;
    }

    while offset + 16 <= inout.len() {
        let ks = encrypt_1x_rk(&rk, rounds, take_counter(counter));
        let chunk = &mut inout[offset..offset + 16];
        xor_store(chunk, ks);
        offset += 16;
    }

    let mut spill = [0u8; 16];
    for lane in &mut rk {
        store_block(&mut spill, *lane);
        *lane = _mm_setzero_si128();
        spill.zeroize();
    }
}
