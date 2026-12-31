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
    cbc, evp_aead, evp_block, evp_hash, evp_hpke, evp_kdf, evp_kem, evp_mac, evp_misc, evp_pki,
    evp_pq_sign, evp_sign, evp_stream, evp_xts, fail, ffi_catch, ffi_catch_or, ffi_error, math,
    optional_bytes, optional_slice, optional_slice_mut, pkey, set_last_crypto_error,
    set_last_error, slice_from_raw_parts, slice_from_raw_parts_mut, write_buffer,
    write_two_buffers, CROWN_ERR_GENERIC, CROWN_ERR_INVALID_ARGUMENT, CROWN_ERR_INVALID_KEY,
    CROWN_ERR_INVALID_LENGTH, CROWN_ERR_NULL, CROWN_ERR_RNG, CROWN_ERR_UNSUPPORTED,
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
        match input.kind % 12 {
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
            10 => fuzz_pki(input.mode, key, data, extra),
            _ => fuzz_kdf_asym(input.alg, input.mode, input.flags, key, data, extra),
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
        0 => AeadCipher::crown_aead_cipher_new_aes_gcm(kptr, klen),
        1 => AeadCipher::crown_aead_cipher_new_chacha20_poly1305(kptr, klen),
        2 => AeadCipher::crown_aead_cipher_new_xchacha20_poly1305(kptr, klen),
        3 => AeadCipher::crown_aead_cipher_new_aes_gcm_siv(kptr, klen),
        4 => AeadCipher::crown_aead_cipher_new_ascon_aead128(kptr, klen),
        _ => AeadCipher::crown_aead_cipher_new_aes_siv(kptr, klen),
    };
    // Null handle: tag/nonce queries and seal/open must not crash.
    let _ = AeadCipher::crown_aead_cipher_tag_size(std::ptr::null());
    let _ = AeadCipher::crown_aead_cipher_nonce_size(std::ptr::null());
    let mut scratch = [0u8; 16];
    let _ = AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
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
    AeadCipher::crown_aead_cipher_free(std::ptr::null_mut());

    if cipher.is_null() {
        return;
    }
    let tag_size = AeadCipher::crown_aead_cipher_tag_size(cipher);
    let nonce_size = AeadCipher::crown_aead_cipher_nonce_size(cipher);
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
        let _ = AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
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
    let sealed = AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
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
        let _ = AeadCipher::crown_aead_cipher_open_in_place_separate_tag(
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
    let _ = AeadCipher::crown_aead_cipher_open_in_place_separate_tag(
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
    AeadCipher::crown_aead_cipher_free(cipher);
}

unsafe fn fuzz_block(alg: u8, mode: u8, key: &[u8], iv: &[u8], data: &[u8]) {
    use cabi::cbc::{crown_cbc_block_size, crown_cbc_crypt, crown_cbc_free, crown_cbc_new_aes};
    use cabi::evp_block::BlockCipher;
    let (kptr, klen) = in_ptr(key, mode);
    let (iptr, ilen) = in_ptr(iv, mode.wrapping_add(1));
    let cipher = match alg % 4 {
        0 => BlockCipher::crown_block_cipher_new_aes_cbc(kptr, klen, iptr, ilen),
        1 => BlockCipher::crown_block_cipher_new_sm4_cbc(kptr, klen, iptr, ilen),
        2 => BlockCipher::crown_block_cipher_new_aria_cbc(kptr, klen, iptr, ilen),
        _ => BlockCipher::crown_block_cipher_new_aes_cbc(std::ptr::null(), 16, iptr, ilen),
    };
    let mut out_len = 0usize;
    let _ = BlockCipher::crown_block_cipher_encrypt(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        1,
        0,
        std::ptr::null_mut(),
    );
    let _ = BlockCipher::crown_block_cipher_decrypt(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        1,
        &mut out_len,
    );
    BlockCipher::crown_block_cipher_free(std::ptr::null_mut());
    if !cipher.is_null() {
        let mut buf = vec![0u8; data.len() + 32];
        buf[..data.len()].copy_from_slice(data);
        let _ = BlockCipher::crown_block_cipher_encrypt(
            cipher,
            buf.as_mut_ptr(),
            buf.len(),
            data.len(),
            &mut out_len,
        );
        let _ = BlockCipher::crown_block_cipher_decrypt(
            cipher,
            buf.as_mut_ptr(),
            buf.len(),
            &mut out_len,
        );
        // Query-style: null output length pointer.
        let _ = BlockCipher::crown_block_cipher_encrypt(
            cipher,
            buf.as_mut_ptr(),
            buf.len(),
            data.len().min(buf.len()),
            std::ptr::null_mut(),
        );
        BlockCipher::crown_block_cipher_free(cipher);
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
        0 => Hash::crown_hash_new_sha256(),
        1 => Hash::crown_hash_new_sha512(),
        2 => Hash::crown_hash_new_sha3_256(),
        3 => Hash::crown_hash_new_sm3(),
        4 => Hash::crown_hash_new_shake128(),
        _ => Hash::crown_hash_new_blake2s(kptr, klen, 32),
    };
    let _ = Hash::crown_hash_size(std::ptr::null());
    let _ = Hash::crown_hash_block_size(std::ptr::null());
    let _ = Hash::crown_hash_write(std::ptr::null_mut(), dptr, dlen);
    let _ = Hash::crown_hash_sum(std::ptr::null_mut(), std::ptr::null_mut(), 0);
    Hash::crown_hash_free(std::ptr::null_mut());
    if !hash.is_null() {
        let _ = Hash::crown_hash_write(hash, dptr, dlen);
        let _ = Hash::crown_hash_write(hash, std::ptr::null(), 3);
        let empty_byte = 0u8;
        let _ = Hash::crown_hash_write(hash, std::ptr::addr_of!(empty_byte), 0);
        let size = Hash::crown_hash_size(hash).max(1);
        let mut out = vec![0u8; size];
        // Undersized sum buffer.
        let _ = Hash::crown_hash_sum(hash, out.as_mut_ptr(), 0);
        let _ = Hash::crown_hash_sum(hash, out.as_mut_ptr(), out.len());
        let _ = Hash::crown_hash_read(hash, out.as_mut_ptr(), out.len().min(16));
        let _ = Hash::crown_hash_flush(hash);
        Hash::crown_hash_reset(hash);
        let _ = Hash::crown_hash_block_size(hash);
        Hash::crown_hash_free(hash);
    }
    let hmac = Hash::crown_hash_new_sha256_hmac(kptr, klen);
    if !hmac.is_null() {
        let _ = Hash::crown_hash_write(hmac, dptr, dlen);
        let mut out = vec![0u8; 32];
        let _ = Hash::crown_hash_sum(hmac, out.as_mut_ptr(), out.len());
        Hash::crown_hash_free(hmac);
    }

    let (cptr, clen) = in_ptr(extra, mode);
    let mac = match alg % 4 {
        0 => Mac::crown_mac_new_cmac_aes(kptr, klen),
        1 => Mac::crown_mac_new_gmac_aes(kptr, klen, cptr, clen.min(12)),
        2 => Mac::crown_mac_new_siphash(kptr, klen, 8),
        _ => Mac::crown_mac_new_kmac128(kptr, klen, cptr, clen, 32),
    };
    Mac::crown_mac_write(std::ptr::null_mut(), dptr, dlen);
    let _ = Mac::crown_mac_sum(std::ptr::null_mut(), std::ptr::null_mut(), 0);
    Mac::crown_mac_free(std::ptr::null_mut());
    if !mac.is_null() {
        Mac::crown_mac_write(mac, dptr, dlen);
        let mut out = vec![0u8; 64];
        let _ = Mac::crown_mac_sum(mac, out.as_mut_ptr(), 0);
        let _ = Mac::crown_mac_sum(mac, out.as_mut_ptr(), out.len());
        Mac::crown_mac_free(mac);
    }
}

unsafe fn fuzz_stream_xts(alg: u8, mode: u8, key: &[u8], iv: &[u8], data: &[u8]) {
    use cabi::evp_stream::StreamCipher;
    use cabi::evp_xts::Xts;
    let (kptr, klen) = in_ptr(key, mode);
    let (iptr, ilen) = in_ptr(iv, mode.wrapping_add(1));
    let stream = match alg % 4 {
        0 => StreamCipher::crown_stream_cipher_new_aes_ctr(kptr, klen, iptr, ilen),
        1 => StreamCipher::crown_stream_cipher_new_chacha20(kptr, klen, iptr, ilen),
        2 => StreamCipher::crown_stream_cipher_new_sm4_ctr(kptr, klen, iptr, ilen),
        _ => {
            StreamCipher::crown_stream_cipher_new_aes_ctr(std::ptr::null(), 16, std::ptr::null(), 8)
        }
    };
    let _ =
        StreamCipher::crown_stream_cipher_encrypt(std::ptr::null_mut(), std::ptr::null_mut(), 1);
    StreamCipher::crown_stream_cipher_free(std::ptr::null_mut());
    if !stream.is_null() {
        let mut buf = data.to_vec();
        if buf.is_empty() {
            let mut b = 0u8;
            let _ = StreamCipher::crown_stream_cipher_encrypt(stream, std::ptr::addr_of_mut!(b), 0);
        } else {
            let _ = StreamCipher::crown_stream_cipher_encrypt(stream, buf.as_mut_ptr(), buf.len());
            let _ = StreamCipher::crown_stream_cipher_decrypt(stream, buf.as_mut_ptr(), buf.len());
        }
        StreamCipher::crown_stream_cipher_free(stream);
    }

    let xts = match alg % 3 {
        0 => Xts::crown_xts_new_aes(kptr, klen),
        1 => Xts::crown_xts_new_sm4(kptr, klen),
        _ => Xts::crown_xts_new_sm4_gb(kptr, klen),
    };
    let _ = Xts::crown_xts_encrypt(
        std::ptr::null(),
        std::ptr::null(),
        16,
        std::ptr::null_mut(),
        1,
    );
    Xts::crown_xts_free(std::ptr::null_mut());
    if !xts.is_null() {
        let mut buf = data.to_vec();
        let (tptr, tlen) = in_ptr(iv, mode);
        if !buf.is_empty() {
            let _ = Xts::crown_xts_encrypt(xts, tptr, tlen, buf.as_mut_ptr(), buf.len());
            let _ = Xts::crown_xts_decrypt(xts, tptr, tlen, buf.as_mut_ptr(), buf.len());
        }
        Xts::crown_xts_free(xts);
    }
}

unsafe fn fuzz_misc(mode: u8, key: &[u8], tweak: &[u8], data: &[u8]) {
    use cabi::evp_misc::{
        crown_aes_key_unwrap, crown_aes_key_unwrap_padded, crown_aes_key_wrap,
        crown_aes_key_wrap_padded, crown_ff1_decrypt_decimal, crown_ff1_encrypt_decimal,
        crown_free_buf,
    };
    let (kptr, klen) = in_ptr(key, mode);
    let (dptr, dlen) = in_ptr(data, mode.wrapping_add(1));
    let (tptr, tlen) = in_ptr(tweak, mode.wrapping_add(2));
    let mut out_len = 0usize;
    for ptr in [
        crown_aes_key_wrap(kptr, klen, dptr, dlen, &mut out_len),
        crown_aes_key_unwrap(kptr, klen, dptr, dlen, &mut out_len),
        crown_aes_key_wrap_padded(kptr, klen, dptr, dlen, &mut out_len),
        crown_aes_key_unwrap_padded(kptr, klen, dptr, dlen, &mut out_len),
    ] {
        crown_free_buf(ptr, out_len);
    }
    // Null length pointer and null buffer.
    let dangling = crown_aes_key_wrap(kptr, klen, dptr, dlen, std::ptr::null_mut());
    crown_free_buf(dangling, 0);
    crown_free_buf(std::ptr::null_mut(), 0);
    crown_free_buf(std::ptr::null_mut(), 32);

    let dec = digits(data);
    let (dec_ptr, dec_len) = if dec.is_empty() {
        (std::ptr::null(), 0)
    } else {
        (dec.as_ptr(), dec.len())
    };
    let enc = crown_ff1_encrypt_decimal(kptr, klen, tptr, tlen, dec_ptr, dec_len, &mut out_len);
    if !enc.is_null() {
        let dec_out = crown_ff1_decrypt_decimal(kptr, klen, tptr, tlen, enc, out_len, &mut out_len);
        crown_free_buf(dec_out, out_len);
    }
    crown_free_buf(enc, out_len);
    let bad = crown_ff1_encrypt_decimal(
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
    use cabi::evp_sign::{
        crown_ed25519_keygen, crown_ed25519_sign, crown_ed25519_verify, crown_ed25519_verify_strict,
    };
    let mut seed = [0u8; 32];
    let mut public = [0u8; 32];
    let _ = crown_ed25519_keygen(std::ptr::null_mut(), public.as_mut_ptr());
    let _ = crown_ed25519_keygen(seed.as_mut_ptr(), std::ptr::null_mut());
    if mode % 3 == 0 {
        let _ = crown_ed25519_keygen(seed.as_mut_ptr(), public.as_mut_ptr());
    }
    let mut out = [0u8; 64];
    let (kptr, klen) = in_ptr(key, mode);
    let (mptr, mlen) = in_ptr(msg, mode.wrapping_add(1));
    let _ = crown_ed25519_sign(kptr, klen, mptr, mlen, std::ptr::null_mut());
    let _ = crown_ed25519_sign(kptr, klen, mptr, mlen, out.as_mut_ptr());
    let (sptr, slen) = in_ptr(sig, mode.wrapping_add(2));
    let _ = crown_ed25519_verify(kptr, klen, mptr, mlen, sptr, slen);
    let _ = crown_ed25519_verify_strict(
        public.as_ptr(),
        public.len(),
        mptr,
        mlen,
        out.as_ptr(),
        out.len(),
    );
    let _ = crown_ed25519_verify(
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
    use cabi::evp_kem::{crown_ml_kem_decapsulate, crown_ml_kem_encapsulate, crown_ml_kem_keygen};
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
        crown_ml_kem_keygen(variant, seed.as_ptr(), seed.len(), pk, pk_len, sk, sk_len)
    });
    let _ = crown_ml_kem_keygen(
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
        let _ = crown_ml_kem_decapsulate(
            variant,
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
            shared.as_mut_ptr(),
        );
        let _ = crown_ml_kem_decapsulate(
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
    let q = crown_ml_kem_encapsulate(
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
        let _ = crown_ml_kem_encapsulate(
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
        let _ = crown_ml_kem_decapsulate(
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
    let _ = crown_ml_kem_decapsulate(
        variant,
        sk.as_ptr(),
        sk.len(),
        data.as_ptr(),
        data.len(),
        shared.as_mut_ptr(),
    );
    let _ = crown_ml_kem_encapsulate(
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
        crown_ml_dsa_keygen, crown_ml_dsa_sign, crown_ml_dsa_verify, crown_slh_dsa_keygen,
        crown_slh_dsa_sign, crown_slh_dsa_verify,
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
        crown_ml_dsa_keygen(variant, seed.as_ptr(), seed.len(), pk, pk_len, sk, sk_len)
    });
    let (mptr, mlen) = in_ptr(msg, mode);
    let (cptr, clen) = in_ptr(ctx, mode.wrapping_add(1));
    let mut sig_len = 0usize;
    if rc == 0 && flags & 2 == 0 {
        let q = crown_ml_dsa_sign(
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
            let _ = crown_ml_dsa_sign(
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
            let _ = crown_ml_dsa_verify(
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
    let _ = crown_ml_dsa_sign(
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
    let _ = crown_ml_dsa_verify(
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
    let _ = crown_slh_dsa_keygen(
        bogus.as_ptr(),
        bogus.len(),
        key.as_ptr(),
        key.len(),
        std::ptr::null_mut(),
        &mut pk_len,
        std::ptr::null_mut(),
        &mut sk_len,
    );
    let _ = crown_slh_dsa_sign(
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
    let _ = crown_slh_dsa_verify(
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
        let q = crown_slh_dsa_keygen(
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
            let _ = crown_slh_dsa_keygen(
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
            let _ = crown_slh_dsa_sign(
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
            let _ = crown_slh_dsa_verify(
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
        crown_certificate_encode, crown_certificate_free, crown_certificate_parse,
        crown_cmp_message_free, crown_cmp_message_parse, crown_cms_decrypt,
        crown_cms_decrypt_password, crown_crl_free, crown_crl_parse, crown_csr_free,
        crown_csr_parse, crown_ocsp_response_verify, crown_pkcs12_free, crown_pkcs12_parse,
        crown_pkcs7_free, crown_pkcs7_parse, crown_pkcs7_verify, crown_pkcs8_decrypt,
        crown_version,
    };
    let ver = crown_version();
    if !ver.is_null() {
        let _ = std::ffi::CStr::from_ptr(ver);
    }
    let (dptr, dlen) = in_ptr(data, mode);
    let (kptr, klen) = in_ptr(key, mode.wrapping_add(1));
    let (eptr, elen) = in_ptr(extra, mode.wrapping_add(2));

    let cert = crown_certificate_parse(dptr, dlen);
    let csr = crown_csr_parse(dptr, dlen);
    let crl = crown_crl_parse(dptr, dlen);
    let pkcs7 = crown_pkcs7_parse(dptr, dlen);
    let cmp = crown_cmp_message_parse(dptr, dlen);
    let p12 = crown_pkcs12_parse(dptr, dlen, kptr, klen);
    crown_certificate_free(std::ptr::null_mut());
    if !cert.is_null() {
        let mut need = 0usize;
        let q = crown_certificate_encode(cert, std::ptr::null_mut(), &mut need);
        if q == -2 && need > 0 && need < 1_048_576 {
            let mut buf = vec![0u8; need];
            let _ = crown_certificate_encode(cert, buf.as_mut_ptr(), &mut need);
        }
        let _ = crown_certificate_encode(cert, std::ptr::null_mut(), std::ptr::null_mut());
    }
    let _ = crown_pkcs7_verify(std::ptr::null(), std::ptr::null(), 1, std::ptr::null(), 0);
    if !pkcs7.is_null() {
        let _ = crown_pkcs7_verify(pkcs7, eptr, elen, std::ptr::null(), 0);
        let empty = 0u8;
        let _ = crown_pkcs7_verify(pkcs7, std::ptr::addr_of!(empty), 0, kptr, klen);
    }
    let mut out_len = 0usize;
    let _ = crown_pkcs8_decrypt(dptr, dlen, kptr, klen, std::ptr::null_mut(), &mut out_len);
    if out_len > 0 && out_len < 1_048_576 {
        let mut buf = vec![0u8; out_len];
        let _ = crown_pkcs8_decrypt(dptr, dlen, kptr, klen, buf.as_mut_ptr(), &mut out_len);
    }
    let _ = crown_cms_decrypt(
        dptr,
        dlen,
        kptr,
        klen,
        cert,
        std::ptr::null_mut(),
        &mut out_len,
    );
    let _ = crown_cms_decrypt_password(dptr, dlen, kptr, klen, std::ptr::null_mut(), &mut out_len);
    let _ = crown_cms_decrypt(
        std::ptr::null(),
        4,
        std::ptr::null(),
        1,
        std::ptr::null(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    let _ = crown_ocsp_response_verify(dptr, dlen, cert);
    let _ = crown_ocsp_response_verify(std::ptr::null(), 8, std::ptr::null());

    crown_certificate_free(cert);
    crown_csr_free(csr);
    crown_crl_free(crl);
    crown_pkcs7_free(pkcs7);
    crown_cmp_message_free(cmp);
    crown_pkcs12_free(p12);
    crown_csr_free(std::ptr::null_mut());
    crown_crl_free(std::ptr::null_mut());
    crown_pkcs7_free(std::ptr::null_mut());
    crown_cmp_message_free(std::ptr::null_mut());
    crown_pkcs12_free(std::ptr::null_mut());
}

unsafe fn fuzz_kdf_asym(alg: u8, mode: u8, flags: u8, key: &[u8], data: &[u8], extra: &[u8]) {
    use cabi::evp_hpke::{crown_hpke_open_base, crown_hpke_seal_base};
    use cabi::evp_kdf::{
        crown_argon2id_key, crown_argon2id_verify, crown_bcrypt_hash, crown_bcrypt_verify,
        crown_hkdf_derive, crown_hkdf_expand, crown_hkdf_extract, crown_pbkdf2_hmac_sha256,
        crown_scrypt_key, crown_scrypt_verify,
    };
    use cabi::evp_pki::{
        crown_certificate_check_email, crown_certificate_check_host, crown_certificate_check_ip,
        crown_certificate_free, crown_certificate_parse,
    };
    use cabi::evp_sign::{
        crown_ed448_keygen, crown_ed448_sign, crown_ed448_verify, crown_ed448_verify_strict,
    };
    use cabi::pkey::{
        crown_rsa_free, crown_rsa_keygen, crown_rsa_sign_pss, crown_sm2_keygen, crown_sm2_sign,
        crown_sm2_verify, crown_x448_compute, crown_x448_keypair,
    };
    use cabi::{crown_clear_error, crown_last_error_code, crown_last_error_message};

    let (kptr, klen) = in_ptr(key, mode);
    let (dptr, dlen) = in_ptr(data, mode.wrapping_add(1));
    let (eptr, elen) = in_ptr(extra, mode.wrapping_add(2));
    let hash_id = i32::from(alg % 4);

    let mut out = [0u8; 64];
    let _ = crown_hkdf_extract(hash_id, kptr, klen, dptr, dlen, out.as_mut_ptr(), 32);
    let _ = crown_hkdf_expand(
        hash_id,
        kptr,
        klen.min(64),
        eptr,
        elen,
        out.as_mut_ptr(),
        16,
    );
    let _ = crown_hkdf_derive(0, kptr, klen, dptr, dlen, eptr, elen, out.as_mut_ptr(), 32);
    let _ = crown_hkdf_extract(0, std::ptr::null(), 3, dptr, dlen, std::ptr::null_mut(), 32);
    let _ = crown_pbkdf2_hmac_sha256(kptr, klen, dptr, dlen, 1, out.as_mut_ptr(), 16);
    let _ = crown_pbkdf2_hmac_sha256(kptr, klen, dptr, dlen, 0, out.as_mut_ptr(), 16);

    if flags & 1 != 0 {
        let _ = crown_argon2id_key(
            kptr,
            klen.min(32),
            dptr,
            dlen.min(16),
            1,
            32,
            1,
            out.as_mut_ptr(),
            16,
        );
        let _ = crown_argon2id_verify(
            kptr,
            klen.min(32),
            dptr,
            dlen.min(16),
            1,
            32,
            1,
            out.as_ptr(),
            16,
        );
        let _ = crown_scrypt_key(
            kptr,
            klen.min(32),
            dptr,
            dlen.min(16),
            4,
            1,
            1,
            out.as_mut_ptr(),
            16,
        );
        let _ = crown_scrypt_verify(
            kptr,
            klen.min(32),
            dptr,
            dlen.min(16),
            4,
            1,
            1,
            out.as_ptr(),
            16,
        );
    }
    let _ = crown_argon2id_key(kptr, klen, dptr, dlen, 0, 1 << 30, 0, out.as_mut_ptr(), 16);
    let _ = crown_scrypt_key(kptr, klen, dptr, dlen, 40, 0, 0, out.as_mut_ptr(), 8);

    if flags & 2 != 0 {
        let mut blen = 0usize;
        let _ = crown_bcrypt_hash(kptr, klen.min(16), 4, std::ptr::null_mut(), &mut blen);
        if (59..80).contains(&blen) {
            let mut hashed = vec![0u8; blen];
            if crown_bcrypt_hash(kptr, klen.min(16), 4, hashed.as_mut_ptr(), &mut blen) == 0 {
                let _ = crown_bcrypt_verify(hashed.as_ptr(), blen, kptr, klen.min(16));
            }
        }
    }
    let _ = crown_bcrypt_hash(kptr, klen, 0, out.as_mut_ptr(), std::ptr::null_mut());

    let mut seed = [0u8; 57];
    let mut pk = [0u8; 57];
    if crown_ed448_keygen(seed.as_mut_ptr(), pk.as_mut_ptr()) == 0 && flags & 4 != 0 {
        let mut sig = [0u8; 114];
        let _ = crown_ed448_sign(
            seed.as_ptr(),
            seed.len(),
            dptr,
            dlen.min(32),
            eptr,
            elen.min(8),
            sig.as_mut_ptr(),
        );
        let _ = crown_ed448_verify(
            pk.as_ptr(),
            pk.len(),
            dptr,
            dlen.min(32),
            std::ptr::null(),
            0,
            sig.as_ptr(),
            sig.len(),
        );
        let _ = crown_ed448_verify_strict(
            pk.as_ptr(),
            pk.len(),
            dptr,
            dlen.min(32),
            std::ptr::null(),
            0,
            sig.as_ptr(),
            sig.len(),
        );
    }
    let _ = crown_ed448_sign(
        std::ptr::null(),
        4,
        dptr,
        dlen,
        std::ptr::null(),
        0,
        seed.as_mut_ptr(),
    );

    let (mut xsk, mut xpk) = ([0u8; 56], [0u8; 56]);
    let _ = crown_x448_keypair(xsk.as_mut_ptr(), xpk.as_mut_ptr());
    let _ = crown_x448_compute(xsk.as_ptr(), xpk.as_ptr(), out.as_mut_ptr());
    let _ = crown_x448_keypair(std::ptr::null_mut(), xpk.as_mut_ptr());

    if flags & 8 != 0 {
        let (mut ssk, mut spk) = ([0u8; 32], [0u8; 65]);
        if crown_sm2_keygen(ssk.as_mut_ptr(), spk.as_mut_ptr()) == 0 {
            let mut sig = [0u8; 64];
            let _ = crown_sm2_sign(
                ssk.as_ptr(),
                ssk.len(),
                dptr,
                dlen.min(32),
                std::ptr::null(),
                0,
                sig.as_mut_ptr(),
            );
            let _ = crown_sm2_verify(
                spk.as_ptr(),
                spk.len(),
                dptr,
                dlen.min(32),
                std::ptr::null(),
                0,
                sig.as_ptr(),
                sig.len(),
            );
        }
    }
    let _ = crown_sm2_verify(
        std::ptr::null(),
        2,
        dptr,
        dlen,
        std::ptr::null(),
        1,
        eptr,
        elen,
    );

    // Reject weak sizes; never spend fuzz time on a 2048-bit generation.
    let weak = crown_rsa_keygen(512, 3);
    if !weak.is_null() {
        crown_rsa_free(weak);
    }
    let mut rsa_len = 0usize;
    let _ = crown_rsa_sign_pss(
        std::ptr::null(),
        0,
        dptr,
        dlen,
        32,
        out.as_mut_ptr(),
        &mut rsa_len,
    );

    let mut enc_len = 0usize;
    let mut ct_len = 0usize;
    let _ = crown_hpke_seal_base(
        i32::from(alg % 4),
        i32::from(mode % 3),
        i32::from(flags % 4),
        kptr,
        klen,
        eptr,
        elen,
        dptr,
        dlen,
        dptr,
        dlen.min(32),
        std::ptr::null_mut(),
        &mut enc_len,
        std::ptr::null_mut(),
        &mut ct_len,
    );
    let _ = crown_hpke_open_base(
        0,
        0,
        0,
        kptr,
        klen,
        dptr,
        dlen,
        eptr,
        elen,
        std::ptr::null(),
        0,
        dptr,
        dlen,
        std::ptr::null_mut(),
        &mut ct_len,
    );

    let cert = crown_certificate_parse(dptr, dlen);
    let _ = crown_certificate_check_host(cert, eptr, elen);
    let _ = crown_certificate_check_email(cert, eptr, elen);
    let _ = crown_certificate_check_ip(cert, kptr, klen.min(16));
    let _ = crown_certificate_check_host(std::ptr::null(), std::ptr::null(), 2);
    crown_certificate_free(cert);

    crown_clear_error();
    let _ = crown_last_error_code();
    let msg = crown_last_error_message();
    if !msg.is_null() {
        let _ = std::ffi::CStr::from_ptr(msg);
    }
}
