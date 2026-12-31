//! ARMv8 AES (`core::arch::aarch64`) hardware acceleration.

use core::arch::aarch64::{
    uint8x16_t, vaesdq_u8, vaeseq_u8, vaesimcq_u8, vaesmcq_u8, vdupq_n_u32, vdupq_n_u8, veorq_u8,
    vgetq_lane_u32, vld1q_u8, vreinterpretq_u32_u8, vreinterpretq_u8_u32, vst1q_u8,
};
use zeroize::Zeroize;

use super::AesIntrinsicsKey;
use crate::block::aes::POWX;

#[inline]
pub(super) fn supported() -> bool {
    #[cfg(feature = "std")]
    {
        cfg!(target_endian = "little") && std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(all(target_endian = "little", target_feature = "aes"))
    }
}

#[target_feature(enable = "aes")]
#[inline]
fn load_block(bytes: &[u8]) -> uint8x16_t {
    debug_assert!(bytes.len() >= 16);
    // SAFETY: callers always pass slices with at least 16 readable bytes, and
    // `vld1q_u8` supports unaligned byte loads.
    unsafe { vld1q_u8(bytes.as_ptr()) }
}

#[target_feature(enable = "aes")]
#[inline]
fn store_block(bytes: &mut [u8], v: uint8x16_t) {
    debug_assert!(bytes.len() >= 16);
    // SAFETY: callers always pass slices with at least 16 writable bytes, and
    // `vst1q_u8` supports unaligned byte stores.
    unsafe { vst1q_u8(bytes.as_mut_ptr(), v) }
}

/// Constant-time hardware `SubWord` on a big-endian FIPS-197 key schedule word.
///
/// Replicates `[b0, b1, b2, b3]` into all four AES state columns so `ShiftRows`
/// is the identity, leaving `[S(b0), S(b1), S(b2), S(b3)]` in every lane after
/// `vaeseq_u8(v, 0)`.
#[target_feature(enable = "aes")]
#[inline]
fn sub_word(w: u32) -> u32 {
    let raw = u32::from_ne_bytes(w.to_be_bytes());
    let dup = vreinterpretq_u8_u32(vdupq_n_u32(raw));
    let sub = vaeseq_u8(dup, vdupq_n_u8(0));
    let out = vgetq_lane_u32::<0>(vreinterpretq_u32_u8(sub));
    u32::from_be_bytes(out.to_ne_bytes())
}

#[target_feature(enable = "aes")]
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
        let drk = vaesimcq_u8(rk);
        store_block(&mut out.dec[r], drk);
    }
    out.dec[rounds] = out.enc[0];

    words.zeroize();
    out
}

#[target_feature(enable = "aes")]
#[inline]
fn load_round_keys(keys: &[[u8; 16]; 15], rounds: usize) -> [uint8x16_t; 15] {
    let mut rks = [vdupq_n_u8(0); 15];
    for i in 0..=rounds {
        rks[i] = load_block(&keys[i]);
    }
    rks
}

#[target_feature(enable = "aes")]
#[inline]
fn encrypt_1x(rk: &[uint8x16_t; 15], rounds: usize, mut s: uint8x16_t) -> uint8x16_t {
    for i in 0..rounds - 1 {
        s = vaesmcq_u8(vaeseq_u8(s, rk[i]));
    }
    veorq_u8(vaeseq_u8(s, rk[rounds - 1]), rk[rounds])
}

#[target_feature(enable = "aes")]
#[inline]
fn decrypt_1x(drk: &[uint8x16_t; 15], rounds: usize, mut s: uint8x16_t) -> uint8x16_t {
    for i in 0..rounds - 1 {
        s = vaesimcq_u8(vaesdq_u8(s, drk[i]));
    }
    veorq_u8(vaesdq_u8(s, drk[rounds - 1]), drk[rounds])
}

#[target_feature(enable = "aes")]
#[inline]
fn encrypt_4x(
    rk: &[uint8x16_t; 15],
    rounds: usize,
    mut s0: uint8x16_t,
    mut s1: uint8x16_t,
    mut s2: uint8x16_t,
    mut s3: uint8x16_t,
) -> (uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t) {
    for i in 0..rounds - 1 {
        let k = rk[i];
        s0 = vaesmcq_u8(vaeseq_u8(s0, k));
        s1 = vaesmcq_u8(vaeseq_u8(s1, k));
        s2 = vaesmcq_u8(vaeseq_u8(s2, k));
        s3 = vaesmcq_u8(vaeseq_u8(s3, k));
    }
    let k_penult = rk[rounds - 1];
    let k_last = rk[rounds];
    s0 = veorq_u8(vaeseq_u8(s0, k_penult), k_last);
    s1 = veorq_u8(vaeseq_u8(s1, k_penult), k_last);
    s2 = veorq_u8(vaeseq_u8(s2, k_penult), k_last);
    s3 = veorq_u8(vaeseq_u8(s3, k_penult), k_last);
    (s0, s1, s2, s3)
}

#[target_feature(enable = "aes")]
#[inline]
fn decrypt_4x(
    drk: &[uint8x16_t; 15],
    rounds: usize,
    mut s0: uint8x16_t,
    mut s1: uint8x16_t,
    mut s2: uint8x16_t,
    mut s3: uint8x16_t,
) -> (uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t) {
    for i in 0..rounds - 1 {
        let k = drk[i];
        s0 = vaesimcq_u8(vaesdq_u8(s0, k));
        s1 = vaesimcq_u8(vaesdq_u8(s1, k));
        s2 = vaesimcq_u8(vaesdq_u8(s2, k));
        s3 = vaesimcq_u8(vaesdq_u8(s3, k));
    }
    let k_penult = drk[rounds - 1];
    let k_last = drk[rounds];
    s0 = veorq_u8(vaesdq_u8(s0, k_penult), k_last);
    s1 = veorq_u8(vaesdq_u8(s1, k_penult), k_last);
    s2 = veorq_u8(vaesdq_u8(s2, k_penult), k_last);
    s3 = veorq_u8(vaesdq_u8(s3, k_penult), k_last);
    (s0, s1, s2, s3)
}

#[target_feature(enable = "aes")]
pub(super) fn encrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    let rounds = key.rounds as usize;
    let rk = load_round_keys(&key.enc, rounds);
    let s = encrypt_1x(&rk, rounds, load_block(&inout[..16]));
    store_block(&mut inout[..16], s);
}

#[target_feature(enable = "aes")]
pub(super) fn decrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    let rounds = key.rounds as usize;
    let drk = load_round_keys(&key.dec, rounds);
    let s = decrypt_1x(&drk, rounds, load_block(&inout[..16]));
    store_block(&mut inout[..16], s);
}

#[target_feature(enable = "aes")]
pub(super) fn ecb_crypt(key: &AesIntrinsicsKey, inout: &mut [u8], enc: bool) {
    let rounds = key.rounds as usize;
    let (chunks, rem) = inout.as_chunks_mut::<64>();
    if enc {
        let rk = load_round_keys(&key.enc, rounds);
        for chunk in chunks {
            let (s0, s1, s2, s3) = encrypt_4x(
                &rk,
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
            let s = encrypt_1x(&rk, rounds, load_block(blk));
            store_block(blk, s);
        }
    } else {
        let drk = load_round_keys(&key.dec, rounds);
        for chunk in chunks {
            let (s0, s1, s2, s3) = decrypt_4x(
                &drk,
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
            let s = decrypt_1x(&drk, rounds, load_block(blk));
            store_block(blk, s);
        }
    }
}

#[target_feature(enable = "aes")]
pub(super) fn cbc_crypt(key: &AesIntrinsicsKey, inout: &mut [u8], iv: &mut [u8; 16], enc: bool) {
    let rounds = key.rounds as usize;
    let mut prev = load_block(iv);

    if enc {
        let rk = load_round_keys(&key.enc, rounds);
        for blk in inout.as_chunks_mut::<16>().0 {
            let pt = load_block(blk);
            prev = encrypt_1x(&rk, rounds, veorq_u8(pt, prev));
            store_block(blk, prev);
        }
    } else {
        let drk = load_round_keys(&key.dec, rounds);
        let (chunks, rem) = inout.as_chunks_mut::<64>();
        for chunk in chunks {
            let c0 = load_block(&chunk[0..16]);
            let c1 = load_block(&chunk[16..32]);
            let c2 = load_block(&chunk[32..48]);
            let c3 = load_block(&chunk[48..64]);
            let (d0, d1, d2, d3) = decrypt_4x(&drk, rounds, c0, c1, c2, c3);
            store_block(&mut chunk[0..16], veorq_u8(d0, prev));
            store_block(&mut chunk[16..32], veorq_u8(d1, c0));
            store_block(&mut chunk[32..48], veorq_u8(d2, c1));
            store_block(&mut chunk[48..64], veorq_u8(d3, c2));
            prev = c3;
        }
        for blk in rem.as_chunks_mut::<16>().0 {
            let ct = load_block(blk);
            let pt = veorq_u8(decrypt_1x(&drk, rounds, ct), prev);
            store_block(blk, pt);
            prev = ct;
        }
    }

    store_block(iv, prev);
}

#[target_feature(enable = "aes")]
pub(super) fn ctr_xor_blocks(
    key: &AesIntrinsicsKey,
    inout: &mut [u8],
    mut ivlo: u64,
    mut ivhi: u64,
) {
    use super::{add128, counter_block};

    let rounds = key.rounds as usize;
    let rk = load_round_keys(&key.enc, rounds);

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
            &rk,
            rounds,
            load_block(&b0),
            load_block(&b1),
            load_block(&b2),
            load_block(&b3),
        );
        let x0 = veorq_u8(load_block(&chunk[0..16]), k0);
        let x1 = veorq_u8(load_block(&chunk[16..32]), k1);
        let x2 = veorq_u8(load_block(&chunk[32..48]), k2);
        let x3 = veorq_u8(load_block(&chunk[48..64]), k3);
        store_block(&mut chunk[0..16], x0);
        store_block(&mut chunk[16..32], x1);
        store_block(&mut chunk[32..48], x2);
        store_block(&mut chunk[48..64], x3);
    }

    while rem.len() >= 16 {
        let blk = counter_block(ivlo, ivhi);
        (ivlo, ivhi) = add128(ivlo, ivhi, 1);
        let ks = encrypt_1x(&rk, rounds, load_block(&blk));
        let out = veorq_u8(load_block(&rem[..16]), ks);
        store_block(&mut rem[..16], out);
        rem = &mut rem[16..];
    }

    if !rem.is_empty() {
        let blk = counter_block(ivlo, ivhi);
        let ks = encrypt_1x(&rk, rounds, load_block(&blk));
        let mut mask = [0u8; 16];
        store_block(&mut mask, ks);
        for (dst, &m) in rem.iter_mut().zip(mask.iter()) {
            *dst ^= m;
        }
        mask.zeroize();
    }
}

#[target_feature(enable = "aes")]
fn xor_store(dst: &mut [u8], ks: uint8x16_t) {
    let x = veorq_u8(load_block(dst), ks);
    store_block(dst, x);
}

#[target_feature(enable = "aes")]
fn gcm_inc32(counter: &mut [u8; 16]) {
    let next = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
        .wrapping_add(1)
        .to_be_bytes();
    counter[12..16].copy_from_slice(&next);
}

#[target_feature(enable = "aes")]
fn take_counter(counter: &mut [u8; 16]) -> uint8x16_t {
    let block = load_block(counter);
    gcm_inc32(counter);
    block
}

/// AES-CTR with a 32-bit big-endian counter (GCM, not the 128-bit `ctr` mode).
///
/// `inout` must be a multiple of 16 bytes. Round keys stay in NEON registers
/// for the whole buffer; 128-byte chunks encrypt eight blocks and 64-byte
/// chunks encrypt four.
#[target_feature(enable = "aes")]
pub(super) fn gcm_ctr32_xor(key: &AesIntrinsicsKey, inout: &mut [u8], counter: &mut [u8; 16]) {
    let rounds = key.rounds as usize;
    let mut rk = load_round_keys(&key.enc, rounds);
    let mut offset = 0;

    while offset + 128 <= inout.len() {
        let (k0, k1, k2, k3) = encrypt_4x(
            &rk,
            rounds,
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
            take_counter(counter),
        );
        let (k4, k5, k6, k7) = encrypt_4x(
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
        let (k0, k1, k2, k3) = encrypt_4x(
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
        let ks = encrypt_1x(&rk, rounds, take_counter(counter));
        let chunk = &mut inout[offset..offset + 16];
        xor_store(chunk, ks);
        offset += 16;
    }

    for lane in &mut rk {
        *lane = vdupq_n_u8(0);
    }
}
