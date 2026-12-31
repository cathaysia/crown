#![no_main]

//! Fuzz the real `crown-cabi` `extern "C"` entry points.
//!
//! `crown-cabi` is a `staticlib` named `crown`, so Cargo cannot link it as an
//! rlib. The sources are compiled into this binary instead. `crate::` paths
//! inside those sources are rebound to this crate root below.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../crown-cabi/src/lib.rs"]
mod cabi;

// `crown-cabi` children refer to `crate::ffi_catch` and `crate::math::OsRng`.
// Those paths must resolve at this crate root when the sources are included
// as a submodule.
#[allow(unused_imports, dead_code)]
use cabi::{
    cbc, evp_aead, evp_block, evp_hash, evp_kem, evp_mac, evp_misc, evp_pki, evp_pq_sign, evp_sign,
    evp_stream, evp_xts, ffi_catch, ffi_catch_or, math, pkey,
};

const MAX: usize = 256;

#[derive(Arbitrary, Debug)]
struct Input {
    kind: u8,
    mode: u8,
    alg: u8,
    flags: u8,
    key: Vec<u8>,
    iv: Vec<u8>,
    data: Vec<u8>,
    extra: Vec<u8>,
}

fn take(bytes: &[u8]) -> &[u8] {
    let n = bytes.len().min(MAX);
    &bytes[..n]
}

/// `(NULL, 0)`, `(NULL, n > 0)`, empty non-null, or the real slice.
fn in_ptr(bytes: &[u8], mode: u8) -> (*const u8, usize) {
    match mode % 4 {
        0 => (std::ptr::null(), 0),
        1 => (std::ptr::null(), bytes.len().saturating_add(1).max(1)),
        2 => {
            // Non-null pointer with a zero length (explicit empty buffer).
            static EMPTY: u8 = 0;
            (std::ptr::addr_of!(EMPTY), 0)
        }
        _ => {
            if bytes.is_empty() {
                static EMPTY: u8 = 0;
                (std::ptr::addr_of!(EMPTY), 0)
            } else {
                (bytes.as_ptr(), bytes.len())
            }
        }
    }
}

fn digits(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b'0' + (b % 10)).take(32).collect()
}

fuzz_target!(|input: Input| {
    let key = take(&input.key);
    let iv = take(&input.iv);
    let data = take(&input.data);
    let extra = take(&input.extra);
    // SAFETY: every pointer passed below is either null or points at a live
    // buffer owned by this frame. Returned handles are freed before return.
    unsafe {
        match input.kind % 11 {
            0 => fuzz_aead(input.alg, input.mode, input.flags, key, iv, data, extra),
            1 => fuzz_block(input.alg, input.mode, key, iv, data),
            2 => fuzz_hash_mac(input.alg, input.mode, key, data, extra),
            3 => fuzz_stream_xts(input.alg, input.mode, key, iv, data),
            4 => fuzz_misc(input.mode, key, iv, data),
            5 => fuzz_math(input.mode, input.flags, key, data),
            6 => fuzz_pkey(input.alg, input.mode, key, data, extra),
            7 => fuzz_ed25519(input.mode, key, data, extra),
            8 => fuzz_kem(input.alg, input.mode, key, data),
            9 => fuzz_pq_sign(input.alg, input.mode, input.flags, key, data, extra),
            _ => fuzz_pki(input.mode, key, data, extra),
        }
    }
});

unsafe fn fuzz_aead(
    alg: u8,
    mode: u8,
    flags: u8,
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    aad: &[u8],
) {
    use cabi::evp_aead::AeadCipher;
    let (kptr, klen) = in_ptr(key, mode);
    let cipher = match alg % 6 {
        0 => AeadCipher::aead_cipher_new_aes_gcm(kptr, klen),
        1 => AeadCipher::aead_cipher_new_chacha20_poly1305(kptr, klen),
        2 => AeadCipher::aead_cipher_new_xchacha20_poly1305(kptr, klen),
        3 => AeadCipher::aead_cipher_new_aes_gcm_siv(kptr, klen),
        4 => AeadCipher::aead_cipher_new_ascon_aead128(kptr, klen),
        _ => AeadCipher::aead_cipher_new_aes_siv(kptr, klen),
    };
    // Null handle: tag/nonce queries and seal/open must not crash.
    let _ = AeadCipher::aead_cipher_tag_size(std::ptr::null());
    let _ = AeadCipher::aead_cipher_nonce_size(std::ptr::null());
    let mut scratch = [0u8; 16];
    let _ = AeadCipher::aead_cipher_seal_in_place_separate_tag(
        std::ptr::null(),
        std::ptr::null_mut(),
        1,
        std::ptr::null(),
        1,
        std::ptr::null(),
        0,
        scratch.as_mut_ptr(),
        scratch.len(),
    );
    AeadCipher::aead_cipher_free(std::ptr::null_mut());

    if cipher.is_null() {
        return;
    }
    let tag_size = AeadCipher::aead_cipher_tag_size(cipher);
    let nonce_size = AeadCipher::aead_cipher_nonce_size(cipher);
    let _ = (tag_size, nonce_size);

    let mut buf = data.to_vec();
    let (nptr, nlen) = in_ptr(nonce, mode.wrapping_add(1));
    let (aptr, alen) = in_ptr(aad, mode.wrapping_add(2));
    let inout = if buf.is_empty() {
        std::ptr::null_mut()
    } else {
        buf.as_mut_ptr()
    };

    // Undersized tag must fail before the buffer is authenticated.
    if tag_size > 0 {
        let mut tiny = vec![0u8; tag_size.saturating_sub(1)];
        let tiny_ptr = if tiny.is_empty() {
            std::ptr::null_mut()
        } else {
            tiny.as_mut_ptr()
        };
        let _ = AeadCipher::aead_cipher_seal_in_place_separate_tag(
            cipher,
            inout,
            buf.len(),
            nptr,
            nlen,
            aptr,
            alen,
            tiny_ptr,
            tiny.len(),
        );
    }

    let mut tag = vec![0u8; tag_size.max(16)];
    let sealed = AeadCipher::aead_cipher_seal_in_place_separate_tag(
        cipher,
        inout,
        buf.len(),
        nptr,
        nlen,
        aptr,
        alen,
        tag.as_mut_ptr(),
        tag.len(),
    );
    if sealed > 0 {
        let _ = AeadCipher::aead_cipher_open_in_place_separate_tag(
            cipher,
            buf.as_mut_ptr(),
            buf.len(),
            tag.as_ptr(),
            sealed as usize,
            nptr,
            nlen,
            aptr,
            alen,
        );
    }
    // Attacker tag, including a null tag pointer when the flag says so.
    let (tptr, tlen) = if flags & 1 == 0 {
        (tag.as_ptr(), tag.len())
    } else {
        (std::ptr::null(), 16)
    };
    let _ = AeadCipher::aead_cipher_open_in_place_separate_tag(
        cipher,
        inout,
        buf.len(),
        tptr,
        tlen,
        nptr,
        nlen,
        aptr,
        alen,
    );
    AeadCipher::aead_cipher_free(cipher);
}

unsafe fn fuzz_block(alg: u8, mode: u8, key: &[u8], iv: &[u8], data: &[u8]) {
    use cabi::cbc::{crown_cbc_block_size, crown_cbc_crypt, crown_cbc_free, crown_cbc_new_aes};
    use cabi::evp_block::BlockCipher;
    let (kptr, klen) = in_ptr(key, mode);
    let (iptr, ilen) = in_ptr(iv, mode.wrapping_add(1));
    let cipher = match alg % 4 {
        0 => BlockCipher::block_cipher_new_aes_cbc(kptr, klen, iptr, ilen),
        1 => BlockCipher::block_cipher_new_sm4_cbc(kptr, klen, iptr, ilen),
        2 => BlockCipher::block_cipher_new_aria_cbc(kptr, klen, iptr, ilen),
        _ => BlockCipher::block_cipher_new_aes_cbc(std::ptr::null(), 16, iptr, ilen),
    };
    let mut out_len = 0usize;
    let _ = BlockCipher::block_cipher_encrypt(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        1,
        0,
        std::ptr::null_mut(),
    );
    let _ = BlockCipher::block_cipher_decrypt(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        1,
        &mut out_len,
    );
    BlockCipher::block_cipher_free(std::ptr::null_mut());
    if !cipher.is_null() {
        let mut buf = vec![0u8; data.len() + 32];
        buf[..data.len()].copy_from_slice(data);
        let _ = BlockCipher::block_cipher_encrypt(
            cipher,
            buf.as_mut_ptr(),
            buf.len(),
            data.len(),
            &mut out_len,
        );
        let _ =
            BlockCipher::block_cipher_decrypt(cipher, buf.as_mut_ptr(), buf.len(), &mut out_len);
        // Query-style: null output length pointer.
        let _ = BlockCipher::block_cipher_encrypt(
            cipher,
            buf.as_mut_ptr(),
            buf.len(),
            data.len().min(buf.len()),
            std::ptr::null_mut(),
        );
        BlockCipher::block_cipher_free(cipher);
    }

    let cbc = crown_cbc_new_aes(kptr, klen, iptr, ilen, (alg & 1) as i32);
    let _ = crown_cbc_block_size(std::ptr::null());
    let _ = crown_cbc_crypt(std::ptr::null_mut(), std::ptr::null_mut(), 4);
    if !cbc.is_null() {
        let _ = crown_cbc_block_size(cbc);
        let mut buf = data.to_vec();
        if !buf.is_empty() {
            let _ = crown_cbc_crypt(cbc, buf.as_mut_ptr(), buf.len());
        }
        // Empty non-null plaintext.
        let mut empty_byte = 0u8;
        let _ = crown_cbc_crypt(cbc, std::ptr::addr_of_mut!(empty_byte), 0);
        crown_cbc_free(cbc);
    }
    crown_cbc_free(std::ptr::null_mut());
}

unsafe fn fuzz_hash_mac(alg: u8, mode: u8, key: &[u8], data: &[u8], extra: &[u8]) {
    use cabi::evp_hash::Hash;
    use cabi::evp_mac::Mac;
    let (kptr, klen) = in_ptr(key, mode);
    let (dptr, dlen) = in_ptr(data, mode.wrapping_add(1));
    let hash = match alg % 6 {
        0 => Hash::hash_new_sha256(),
        1 => Hash::hash_new_sha512(),
        2 => Hash::hash_new_sha3_256(),
        3 => Hash::hash_new_sm3(),
        4 => Hash::hash_new_shake128(),
        _ => Hash::hash_new_blake2s(kptr, klen, 32),
    };
    let _ = Hash::hash_size(std::ptr::null());
    let _ = Hash::hash_block_size(std::ptr::null());
    let _ = Hash::hash_write(std::ptr::null_mut(), dptr, dlen);
    let _ = Hash::hash_sum(std::ptr::null_mut(), std::ptr::null_mut(), 0);
    Hash::hash_free(std::ptr::null_mut());
    if !hash.is_null() {
        let _ = Hash::hash_write(hash, dptr, dlen);
        let _ = Hash::hash_write(hash, std::ptr::null(), 3);
        let empty_byte = 0u8;
        let _ = Hash::hash_write(hash, std::ptr::addr_of!(empty_byte), 0);
        let size = Hash::hash_size(hash).max(1);
        let mut out = vec![0u8; size];
        // Undersized sum buffer.
        let _ = Hash::hash_sum(hash, out.as_mut_ptr(), 0);
        let _ = Hash::hash_sum(hash, out.as_mut_ptr(), out.len());
        let _ = Hash::hash_read(hash, out.as_mut_ptr(), out.len().min(16));
        let _ = Hash::hash_flush(hash);
        Hash::hash_reset(hash);
        let _ = Hash::hash_block_size(hash);
        Hash::hash_free(hash);
    }
    let hmac = Hash::hash_new_sha256_hmac(kptr, klen);
    if !hmac.is_null() {
        let _ = Hash::hash_write(hmac, dptr, dlen);
        let mut out = vec![0u8; 32];
        let _ = Hash::hash_sum(hmac, out.as_mut_ptr(), out.len());
        Hash::hash_free(hmac);
    }

    let (cptr, clen) = in_ptr(extra, mode);
    let mac = match alg % 4 {
        0 => Mac::mac_new_cmac_aes(kptr, klen),
        1 => Mac::mac_new_gmac_aes(kptr, klen, cptr, clen.min(12)),
        2 => Mac::mac_new_siphash(kptr, klen, 8),
        _ => Mac::mac_new_kmac128(kptr, klen, cptr, clen, 32),
    };
    Mac::mac_write(std::ptr::null_mut(), dptr, dlen);
    let _ = Mac::mac_sum(std::ptr::null_mut(), std::ptr::null_mut(), 0);
    Mac::mac_free(std::ptr::null_mut());
    if !mac.is_null() {
        Mac::mac_write(mac, dptr, dlen);
        let mut out = vec![0u8; 64];
        let _ = Mac::mac_sum(mac, out.as_mut_ptr(), 0);
        let _ = Mac::mac_sum(mac, out.as_mut_ptr(), out.len());
        Mac::mac_free(mac);
    }
}

unsafe fn fuzz_stream_xts(alg: u8, mode: u8, key: &[u8], iv: &[u8], data: &[u8]) {
    use cabi::evp_stream::StreamCipher;
    use cabi::evp_xts::Xts;
    let (kptr, klen) = in_ptr(key, mode);
    let (iptr, ilen) = in_ptr(iv, mode.wrapping_add(1));
    let stream = match alg % 4 {
        0 => StreamCipher::stream_cipher_new_aes_ctr(kptr, klen, iptr, ilen),
        1 => StreamCipher::stream_cipher_new_chacha20(kptr, klen, iptr, ilen),
        2 => StreamCipher::stream_cipher_new_sm4_ctr(kptr, klen, iptr, ilen),
        _ => StreamCipher::stream_cipher_new_aes_ctr(std::ptr::null(), 16, std::ptr::null(), 8),
    };
    let _ = StreamCipher::stream_cipher_encrypt(std::ptr::null_mut(), std::ptr::null_mut(), 1);
    StreamCipher::stream_cipher_free(std::ptr::null_mut());
    if !stream.is_null() {
        let mut buf = data.to_vec();
        if buf.is_empty() {
            let mut b = 0u8;
            let _ = StreamCipher::stream_cipher_encrypt(stream, std::ptr::addr_of_mut!(b), 0);
        } else {
            let _ = StreamCipher::stream_cipher_encrypt(stream, buf.as_mut_ptr(), buf.len());
            let _ = StreamCipher::stream_cipher_decrypt(stream, buf.as_mut_ptr(), buf.len());
        }
        StreamCipher::stream_cipher_free(stream);
    }

    let xts = match alg % 3 {
        0 => Xts::xts_new_aes(kptr, klen),
        1 => Xts::xts_new_sm4(kptr, klen),
        _ => Xts::xts_new_sm4_gb(kptr, klen),
    };
    let _ = Xts::xts_encrypt(
        std::ptr::null(),
        std::ptr::null(),
        16,
        std::ptr::null_mut(),
        1,
    );
    Xts::xts_free(std::ptr::null_mut());
    if !xts.is_null() {
        let mut buf = data.to_vec();
        let (tptr, tlen) = in_ptr(iv, mode);
        if !buf.is_empty() {
            let _ = Xts::xts_encrypt(xts, tptr, tlen, buf.as_mut_ptr(), buf.len());
            let _ = Xts::xts_decrypt(xts, tptr, tlen, buf.as_mut_ptr(), buf.len());
        }
        Xts::xts_free(xts);
    }
}

unsafe fn fuzz_misc(mode: u8, key: &[u8], tweak: &[u8], data: &[u8]) {
    use cabi::evp_misc::{
        aes_key_unwrap, aes_key_unwrap_padded, aes_key_wrap, aes_key_wrap_padded, crown_free_buf,
        ff1_decrypt_decimal, ff1_encrypt_decimal,
    };
    let (kptr, klen) = in_ptr(key, mode);
    let (dptr, dlen) = in_ptr(data, mode.wrapping_add(1));
    let (tptr, tlen) = in_ptr(tweak, mode.wrapping_add(2));
    let mut out_len = 0usize;
    for ptr in [
        aes_key_wrap(kptr, klen, dptr, dlen, &mut out_len),
        aes_key_unwrap(kptr, klen, dptr, dlen, &mut out_len),
        aes_key_wrap_padded(kptr, klen, dptr, dlen, &mut out_len),
        aes_key_unwrap_padded(kptr, klen, dptr, dlen, &mut out_len),
    ] {
        crown_free_buf(ptr, out_len);
    }
    // Null length pointer and null buffer.
    let dangling = aes_key_wrap(kptr, klen, dptr, dlen, std::ptr::null_mut());
    crown_free_buf(dangling, 0);
    crown_free_buf(std::ptr::null_mut(), 0);
    crown_free_buf(std::ptr::null_mut(), 32);

    let dec = digits(data);
    let (dec_ptr, dec_len) = if dec.is_empty() {
        (std::ptr::null(), 0)
    } else {
        (dec.as_ptr(), dec.len())
    };
    let enc = ff1_encrypt_decimal(kptr, klen, tptr, tlen, dec_ptr, dec_len, &mut out_len);
    if !enc.is_null() {
        let dec_out = ff1_decrypt_decimal(kptr, klen, tptr, tlen, enc, out_len, &mut out_len);
        crown_free_buf(dec_out, out_len);
    }
    crown_free_buf(enc, out_len);
    let bad = ff1_encrypt_decimal(
        std::ptr::null(),
        8,
        std::ptr::null(),
        1,
        std::ptr::null(),
        4,
        &mut out_len,
    );
    crown_free_buf(bad, out_len);
}

unsafe fn fuzz_math(mode: u8, flags: u8, key: &[u8], data: &[u8]) {
    use cabi::math::{
        crown_bn_bits, crown_bn_bytes, crown_bn_cmp, crown_bn_copy, crown_bn_free,
        crown_bn_from_bin, crown_bn_new, crown_bn_set_from_bin, crown_bn_set_word, crown_bn_sub,
        crown_bn_to_bin, crown_dh_key_pair, crown_dh_secret, crown_dh_validate, crown_random,
    };
    let _ = crown_random(std::ptr::null_mut(), 0);
    let _ = crown_random(std::ptr::null_mut(), 8);
    let mut rnd = [0u8; 16];
    let _ = crown_random(rnd.as_mut_ptr(), rnd.len());

    let (bptr, blen) = in_ptr(data, mode);
    let a = crown_bn_from_bin(bptr, blen);
    let b = crown_bn_from_bin(key.as_ptr(), key.len());
    // >4096-byte inputs are rejected before the bytes are read.
    let huge = vec![0x11u8; 4097];
    let rejected = crown_bn_from_bin(huge.as_ptr(), huge.len());
    assert!(rejected.is_null());
    crown_bn_free(rejected);

    let fresh = crown_bn_new();
    let _ = crown_bn_set_word(std::ptr::null_mut(), 7);
    let _ = crown_bn_set_word(fresh, flags as u32);
    let _ = crown_bn_set_from_bin(fresh, bptr, blen);
    let _ = crown_bn_bits(a);
    let nbytes = crown_bn_bytes(a);
    let _ = crown_bn_cmp(a, b);
    let _ = crown_bn_cmp(std::ptr::null(), b);
    let _ = crown_bn_copy(fresh, a);
    let mut bin = vec![0u8; nbytes.max(1)];
    let _ = crown_bn_to_bin(a, std::ptr::null_mut(), bin.len());
    let _ = crown_bn_to_bin(a, bin.as_mut_ptr(), bin.len());
    let diff = crown_bn_sub(a, b);
    crown_bn_free(diff);
    let sub_null = crown_bn_sub(std::ptr::null(), a);
    crown_bn_free(sub_null);

    let mut priv_k = std::ptr::null_mut();
    let mut pub_k = std::ptr::null_mut();
    let _ = crown_dh_key_pair(a, b, &mut priv_k, &mut pub_k);
    let _ = crown_dh_key_pair(
        std::ptr::null(),
        b,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    let mut secret = std::ptr::null_mut();
    let _ = crown_dh_secret(priv_k, pub_k, a, &mut secret);
    let _ = crown_dh_validate(pub_k, a);
    let _ = crown_dh_validate(std::ptr::null(), a);
    crown_bn_free(secret);
    crown_bn_free(priv_k);
    crown_bn_free(pub_k);
    crown_bn_free(fresh);
    crown_bn_free(a);
    crown_bn_free(b);
    crown_bn_free(std::ptr::null_mut());
}

unsafe fn fuzz_pkey(alg: u8, mode: u8, key: &[u8], data: &[u8], extra: &[u8]) {
    use cabi::pkey::{
        crown_ec_curve_field_bytes, crown_ec_key_curve, crown_ec_key_free, crown_ec_key_generate,
        crown_ec_key_new, crown_ec_key_public, crown_ecdh_compute, crown_ecdsa_sign_digest,
        crown_ecdsa_verify_digest, crown_rsa_e, crown_rsa_free, crown_rsa_n, crown_rsa_new_private,
        crown_rsa_new_public, crown_rsa_sign_digest, crown_rsa_size, crown_rsa_verify_digest,
        crown_x25519, crown_x25519_keypair, crown_x25519_public,
    };
    let _ = crown_ec_curve_field_bytes(alg as u32);
    let mut scalar = [0u8; 32];
    let mut public = [0u8; 32];
    let _ = crown_x25519_public(std::ptr::null(), public.as_mut_ptr());
    let _ = crown_x25519_public(key.as_ptr(), std::ptr::null_mut());
    if key.len() >= 32 {
        let _ = crown_x25519_public(key.as_ptr(), public.as_mut_ptr());
    }
    if key.len() >= 32 && data.len() >= 32 {
        let _ = crown_x25519(key.as_ptr(), data.as_ptr(), scalar.as_mut_ptr());
    }
    let _ = crown_x25519(std::ptr::null(), std::ptr::null(), std::ptr::null_mut());
    let _ = crown_x25519_keypair(std::ptr::null_mut(), public.as_mut_ptr());
    if mode % 5 == 0 {
        let _ = crown_x25519_keypair(scalar.as_mut_ptr(), public.as_mut_ptr());
    }

    let (kptr, klen) = in_ptr(key, mode);
    let (dptr, dlen) = in_ptr(data, mode.wrapping_add(1));
    let ec = if mode % 7 == 0 {
        crown_ec_key_generate(alg as u32 % 3)
    } else {
        crown_ec_key_new(alg as u32 % 3, kptr, klen, dptr, dlen)
    };
    let _ = crown_ec_key_curve(std::ptr::null());
    crown_ec_key_free(std::ptr::null_mut());
    if !ec.is_null() {
        let _ = crown_ec_key_curve(ec);
        let mut out = vec![0u8; 160];
        let _ = crown_ec_key_public(ec, out.as_mut_ptr(), out.len());
        let _ = crown_ecdh_compute(ec, dptr, dlen, out.as_mut_ptr(), out.len());
        let _ = crown_ecdsa_sign_digest(ec, kptr, klen.min(64), out.as_mut_ptr(), out.len());
        crown_ec_key_free(ec);
    }
    let _ = crown_ecdsa_verify_digest(
        alg as u32 % 3,
        dptr,
        dlen,
        kptr,
        klen.min(64),
        extra.as_ptr(),
        extra.len(),
    );

    let (eptr, elen) = in_ptr(extra, mode);
    let rsa = crown_rsa_new_public(kptr, klen, eptr, elen);
    let rsa_priv = crown_rsa_new_private(
        kptr, klen, eptr, elen, dptr, dlen, kptr, klen, dptr, dlen, kptr, klen, dptr, dlen, eptr,
        elen,
    );
    let _ = crown_rsa_size(std::ptr::null());
    crown_rsa_free(std::ptr::null_mut());
    for key in [rsa, rsa_priv] {
        if key.is_null() {
            continue;
        }
        let _ = crown_rsa_size(key);
        let mut out = vec![0u8; 32];
        let _ = crown_rsa_n(key, out.as_mut_ptr(), out.len());
        let _ = crown_rsa_e(key, out.as_mut_ptr(), out.len());
        let _ = crown_rsa_sign_digest(key, dptr, dlen.min(32), out.as_mut_ptr(), out.len());
        let _ = crown_rsa_verify_digest(key, dptr, dlen.min(32), eptr, elen);
        crown_rsa_free(key);
    }
}

unsafe fn fuzz_ed25519(mode: u8, key: &[u8], msg: &[u8], sig: &[u8]) {
    use cabi::evp_sign::{ed25519_keygen, ed25519_sign, ed25519_verify, ed25519_verify_strict};
    let mut seed = [0u8; 32];
    let mut public = [0u8; 32];
    let _ = ed25519_keygen(std::ptr::null_mut(), public.as_mut_ptr());
    let _ = ed25519_keygen(seed.as_mut_ptr(), std::ptr::null_mut());
    if mode % 3 == 0 {
        let _ = ed25519_keygen(seed.as_mut_ptr(), public.as_mut_ptr());
    }
    let mut out = [0u8; 64];
    let (kptr, klen) = in_ptr(key, mode);
    let (mptr, mlen) = in_ptr(msg, mode.wrapping_add(1));
    let _ = ed25519_sign(kptr, klen, mptr, mlen, std::ptr::null_mut());
    let _ = ed25519_sign(kptr, klen, mptr, mlen, out.as_mut_ptr());
    let (sptr, slen) = in_ptr(sig, mode.wrapping_add(2));
    let _ = ed25519_verify(kptr, klen, mptr, mlen, sptr, slen);
    let _ = ed25519_verify_strict(
        public.as_ptr(),
        public.len(),
        mptr,
        mlen,
        out.as_ptr(),
        out.len(),
    );
    let _ = ed25519_verify(
        std::ptr::null(),
        32,
        std::ptr::null(),
        0,
        std::ptr::null(),
        64,
    );
}

/// Run a query-capacity (`-2`) loop: null buffers discover the size, then the
/// call is repeated into freshly allocated buffers.
unsafe fn query_two(
    mut call: impl FnMut(*mut u8, *mut usize, *mut u8, *mut usize) -> i32,
) -> (Vec<u8>, Vec<u8>, i32) {
    let mut a_len = 0usize;
    let mut b_len = 0usize;
    let rc = call(
        std::ptr::null_mut(),
        &mut a_len,
        std::ptr::null_mut(),
        &mut b_len,
    );
    if rc != -2 {
        return (Vec::new(), Vec::new(), rc);
    }
    // A too-small capacity must also report `-2` and both lengths.
    a_len = a_len.saturating_sub(1);
    let rc_small = call(
        std::ptr::null_mut(),
        &mut a_len,
        std::ptr::null_mut(),
        &mut b_len,
    );
    if rc_small != -2 {
        return (Vec::new(), Vec::new(), rc_small);
    }
    let mut a = vec![0u8; a_len];
    let mut b = vec![0u8; b_len];
    let rc_ok = call(a.as_mut_ptr(), &mut a_len, b.as_mut_ptr(), &mut b_len);
    if rc_ok == 0 {
        a.truncate(a_len);
        b.truncate(b_len);
    }
    (a, b, rc_ok)
}

unsafe fn fuzz_kem(alg: u8, mode: u8, key: &[u8], data: &[u8]) {
    use cabi::evp_kem::{ml_kem_decapsulate, ml_kem_encapsulate, ml_kem_keygen};
    let variant = match alg % 4 {
        0 => 512,
        1 => 768,
        2 => 1024,
        _ => 0, // rejected variant
    };
    let seed = if mode % 2 == 0 {
        // Deterministic 64-byte seed so the `-2` loop can succeed.
        let mut seed = [7u8; 64];
        let n = key.len().min(64);
        seed[..n].copy_from_slice(&key[..n]);
        seed.to_vec()
    } else {
        key.to_vec()
    };
    let (pk, sk, rc) = query_two(|pk, pk_len, sk, sk_len| {
        ml_kem_keygen(variant, seed.as_ptr(), seed.len(), pk, pk_len, sk, sk_len)
    });
    let _ = ml_kem_keygen(
        variant,
        std::ptr::null(),
        64,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    if rc != 0 {
        let mut shared = [0u8; 32];
        let _ = ml_kem_decapsulate(
            variant,
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
            shared.as_mut_ptr(),
        );
        let _ = ml_kem_decapsulate(
            variant,
            std::ptr::null(),
            8,
            std::ptr::null(),
            1,
            std::ptr::null_mut(),
        );
        return;
    }
    let message = [9u8; 32];
    let mut ct_len = 0usize;
    let q = ml_kem_encapsulate(
        variant,
        pk.as_ptr(),
        pk.len(),
        message.as_ptr(),
        message.len(),
        std::ptr::null_mut(),
        &mut ct_len,
        std::ptr::null_mut(),
    );
    if q == -2 && ct_len > 0 {
        let mut ct = vec![0u8; ct_len];
        let mut shared = [0u8; 32];
        let _ = ml_kem_encapsulate(
            variant,
            pk.as_ptr(),
            pk.len(),
            message.as_ptr(),
            message.len(),
            ct.as_mut_ptr(),
            &mut ct_len,
            shared.as_mut_ptr(),
        );
        let mut opened = [0u8; 32];
        let _ = ml_kem_decapsulate(
            variant,
            sk.as_ptr(),
            sk.len(),
            ct.as_ptr(),
            ct_len,
            opened.as_mut_ptr(),
        );
    }
    // Wrong-length and null ciphertext.
    let mut shared = [0u8; 32];
    let _ = ml_kem_decapsulate(
        variant,
        sk.as_ptr(),
        sk.len(),
        data.as_ptr(),
        data.len(),
        shared.as_mut_ptr(),
    );
    let _ = ml_kem_encapsulate(
        variant,
        std::ptr::null(),
        4,
        std::ptr::null(),
        32,
        std::ptr::null_mut(),
        &mut ct_len,
        shared.as_mut_ptr(),
    );
}

unsafe fn fuzz_pq_sign(alg: u8, mode: u8, flags: u8, key: &[u8], msg: &[u8], ctx: &[u8]) {
    use cabi::evp_pq_sign::{
        ml_dsa_keygen, ml_dsa_sign, ml_dsa_verify, slh_dsa_keygen, slh_dsa_sign, slh_dsa_verify,
    };
    let variant = match alg % 4 {
        0 => 44,
        1 => 65,
        2 => 87,
        _ => 1,
    };
    let seed = if flags & 1 == 0 {
        let mut seed = [3u8; 32];
        let n = key.len().min(32);
        seed[..n].copy_from_slice(&key[..n]);
        seed.to_vec()
    } else {
        key.to_vec()
    };
    let (pk, sk, rc) = query_two(|pk, pk_len, sk, sk_len| {
        ml_dsa_keygen(variant, seed.as_ptr(), seed.len(), pk, pk_len, sk, sk_len)
    });
    let (mptr, mlen) = in_ptr(msg, mode);
    let (cptr, clen) = in_ptr(ctx, mode.wrapping_add(1));
    let mut sig_len = 0usize;
    if rc == 0 && flags & 2 == 0 {
        let q = ml_dsa_sign(
            variant,
            sk.as_ptr(),
            sk.len(),
            mptr,
            mlen.min(32),
            cptr,
            clen.min(16),
            std::ptr::null_mut(),
            &mut sig_len,
        );
        if q == -2 && sig_len > 0 && sig_len < 8192 {
            let mut sig = vec![0u8; sig_len];
            let _ = ml_dsa_sign(
                variant,
                sk.as_ptr(),
                sk.len(),
                mptr,
                mlen.min(32),
                cptr,
                clen.min(16),
                sig.as_mut_ptr(),
                &mut sig_len,
            );
            let _ = ml_dsa_verify(
                variant,
                pk.as_ptr(),
                pk.len(),
                mptr,
                mlen.min(32),
                cptr,
                clen.min(16),
                sig.as_ptr(),
                sig_len,
            );
        }
    }
    let _ = ml_dsa_sign(
        variant,
        std::ptr::null(),
        8,
        std::ptr::null(),
        1,
        std::ptr::null(),
        0,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    let _ = ml_dsa_verify(
        variant,
        key.as_ptr(),
        key.len(),
        mptr,
        mlen,
        cptr,
        clen,
        msg.as_ptr(),
        msg.len(),
    );

    // Attacker-controlled names stay short and prefixed so they cannot select
    // a real parameter set and run a multi-second signature.
    let mut bogus = b"x".to_vec();
    bogus.extend_from_slice(&key[..key.len().min(12)]);
    let mut pk_len = 0usize;
    let mut sk_len = 0usize;
    let _ = slh_dsa_keygen(
        bogus.as_ptr(),
        bogus.len(),
        key.as_ptr(),
        key.len(),
        std::ptr::null_mut(),
        &mut pk_len,
        std::ptr::null_mut(),
        &mut sk_len,
    );
    let _ = slh_dsa_sign(
        bogus.as_ptr(),
        bogus.len(),
        key.as_ptr(),
        key.len().min(8),
        mptr,
        mlen,
        cptr,
        clen,
        std::ptr::null_mut(),
        &mut sig_len,
    );
    let _ = slh_dsa_verify(
        std::ptr::null(),
        4,
        std::ptr::null(),
        1,
        std::ptr::null(),
        0,
        std::ptr::null(),
        0,
        std::ptr::null(),
        1,
    );
    // One real fast parameter set: keygen only (sign would dominate runtime).
    if flags & 4 != 0 {
        let name = b"SLH-DSA-SHAKE-128f";
        let seed = [5u8; 48];
        let mut pk_len = 0usize;
        let mut sk_len = 0usize;
        let q = slh_dsa_keygen(
            name.as_ptr(),
            name.len(),
            seed.as_ptr(),
            seed.len(),
            std::ptr::null_mut(),
            &mut pk_len,
            std::ptr::null_mut(),
            &mut sk_len,
        );
        if q == -2 {
            let mut pk = vec![0u8; pk_len];
            let mut sk = vec![0u8; sk_len];
            let _ = slh_dsa_keygen(
                name.as_ptr(),
                name.len(),
                seed.as_ptr(),
                seed.len(),
                pk.as_mut_ptr(),
                &mut pk_len,
                sk.as_mut_ptr(),
                &mut sk_len,
            );
            // Wrong-length private key is rejected before signing.
            let _ = slh_dsa_sign(
                name.as_ptr(),
                name.len(),
                sk.as_ptr(),
                1,
                mptr,
                0,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                &mut sig_len,
            );
            let _ = slh_dsa_verify(
                name.as_ptr(),
                name.len(),
                pk.as_ptr(),
                1,
                mptr,
                0,
                std::ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
            );
        }
    }
}

unsafe fn fuzz_pki(mode: u8, key: &[u8], data: &[u8], extra: &[u8]) {
    use cabi::evp_pki::{
        certificate_encode, certificate_free, certificate_parse, cmp_message_free,
        cmp_message_parse, cms_decrypt, cms_decrypt_password, crl_free, crl_parse, crown_version,
        csr_free, csr_parse, ocsp_response_verify, pkcs12_free, pkcs12_parse, pkcs7_free,
        pkcs7_parse, pkcs7_verify, pkcs8_decrypt,
    };
    let ver = crown_version();
    if !ver.is_null() {
        let _ = std::ffi::CStr::from_ptr(ver);
    }
    let (dptr, dlen) = in_ptr(data, mode);
    let (kptr, klen) = in_ptr(key, mode.wrapping_add(1));
    let (eptr, elen) = in_ptr(extra, mode.wrapping_add(2));

    let cert = certificate_parse(dptr, dlen);
    let csr = csr_parse(dptr, dlen);
    let crl = crl_parse(dptr, dlen);
    let pkcs7 = pkcs7_parse(dptr, dlen);
    let cmp = cmp_message_parse(dptr, dlen);
    let p12 = pkcs12_parse(dptr, dlen, kptr, klen);
    certificate_free(std::ptr::null_mut());
    if !cert.is_null() {
        let mut need = 0usize;
        let q = certificate_encode(cert, std::ptr::null_mut(), &mut need);
        if q == -2 && need > 0 && need < 1_048_576 {
            let mut buf = vec![0u8; need];
            let _ = certificate_encode(cert, buf.as_mut_ptr(), &mut need);
        }
        let _ = certificate_encode(cert, std::ptr::null_mut(), std::ptr::null_mut());
    }
    let _ = pkcs7_verify(std::ptr::null(), std::ptr::null(), 1, std::ptr::null(), 0);
    if !pkcs7.is_null() {
        let _ = pkcs7_verify(pkcs7, eptr, elen, std::ptr::null(), 0);
        let empty = 0u8;
        let _ = pkcs7_verify(pkcs7, std::ptr::addr_of!(empty), 0, kptr, klen);
    }
    let mut out_len = 0usize;
    let _ = pkcs8_decrypt(dptr, dlen, kptr, klen, std::ptr::null_mut(), &mut out_len);
    if out_len > 0 && out_len < 1_048_576 {
        let mut buf = vec![0u8; out_len];
        let _ = pkcs8_decrypt(dptr, dlen, kptr, klen, buf.as_mut_ptr(), &mut out_len);
    }
    let _ = cms_decrypt(
        dptr,
        dlen,
        kptr,
        klen,
        cert,
        std::ptr::null_mut(),
        &mut out_len,
    );
    let _ = cms_decrypt_password(dptr, dlen, kptr, klen, std::ptr::null_mut(), &mut out_len);
    let _ = cms_decrypt(
        std::ptr::null(),
        4,
        std::ptr::null(),
        1,
        std::ptr::null(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    let _ = ocsp_response_verify(dptr, dlen, cert);
    let _ = ocsp_response_verify(std::ptr::null(), 8, std::ptr::null());

    certificate_free(cert);
    csr_free(csr);
    crl_free(crl);
    pkcs7_free(pkcs7);
    cmp_message_free(cmp);
    pkcs12_free(p12);
    csr_free(std::ptr::null_mut());
    crl_free(std::ptr::null_mut());
    pkcs7_free(std::ptr::null_mut());
    cmp_message_free(std::ptr::null_mut());
    pkcs12_free(std::ptr::null_mut());
}
