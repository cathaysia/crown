use crate::core::{ExtendableOutput, Update, XofReader};
use crate::hash::Hash;
use sha3::Digest;

/// Message used by the multi-block golden vectors below.
fn long_message() -> Vec<u8> {
    let mut m: Vec<u8> = (0u8..=255).collect();
    for _ in 0..3 {
        m.extend_from_slice(b"crown-keccak-kmac-parity-vector");
    }
    m
}

#[test]
fn rustcrypto_sha3_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_5A30);
    let boundary_lens = [0usize, 1, 71, 72, 73, 103, 104, 105, 135, 136, 137, 272];
    for &len in &boundary_lens {
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        assert_eq!(super::sum256(&buf), &sha3::Sha3_256::digest(&buf)[..]);
        assert_eq!(super::sum384(&buf), &sha3::Sha3_384::digest(&buf)[..]);
        assert_eq!(super::sum512(&buf), &sha3::Sha3_512::digest(&buf)[..]);
    }

    for iter in 0..256 {
        let s: usize = rng.random_range(0..1000);
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);
        assert_eq!(
            super::sum256(&buf),
            &sha3::Sha3_256::digest(&buf)[..],
            "sha3-256 iter={iter} len={s}"
        );
        assert_eq!(
            super::sum384(&buf),
            &sha3::Sha3_384::digest(&buf)[..],
            "sha3-384 iter={iter} len={s}"
        );
        assert_eq!(
            super::sum512(&buf),
            &sha3::Sha3_512::digest(&buf)[..],
            "sha3-512 iter={iter} len={s}"
        );
    }
}

#[test]
fn rustcrypto_legacy_keccak_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_5A31);
    for iter in 0..256 {
        let s: usize = if iter < 12 {
            [0, 1, 71, 72, 73, 103, 104, 105, 135, 136, 137, 144][iter]
        } else {
            rng.random_range(0..1000)
        };
        let mut buf = vec![0u8; s];
        rng.fill_bytes(&mut buf);

        let mut h = super::new_legacy_keccak224();
        h.update(&buf);
        assert_eq!(
            h.sum().as_slice(),
            &sha3::Keccak224::digest(&buf)[..],
            "keccak224 iter={iter} len={s}"
        );

        let mut h = super::new_legacy_keccak256();
        h.update(&buf);
        assert_eq!(
            h.sum().as_slice(),
            &sha3::Keccak256::digest(&buf)[..],
            "keccak256 iter={iter} len={s}"
        );

        let mut h = super::new_legacy_keccak384();
        h.update(&buf);
        assert_eq!(
            h.sum().as_slice(),
            &sha3::Keccak384::digest(&buf)[..],
            "keccak384 iter={iter} len={s}"
        );

        let mut h = super::new_legacy_keccak512();
        h.update(&buf);
        assert_eq!(
            h.sum().as_slice(),
            &sha3::Keccak512::digest(&buf)[..],
            "keccak512 iter={iter} len={s}"
        );
    }
}

/// Golden vectors generated with the vendored OpenSSL 3.5.8 CLI
/// (`printf %s <msg> | openssl dgst -keccak-224`, etc.).
#[test]
fn openssl_legacy_keccak_kat() {
    let cases: [(Vec<u8>, &str, &str, &str, &str);
        3] = [
        (
            b"".to_vec(),
            "f71837502ba8e10837bdd8d365adb85591895602fc552b48b7390abd",
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            "2c23146a63a29acf99e73b88f8c24eaa7dc60aa771780ccc006afbfa8fe2479b2dd2b21362337441ac12b515911957ff",
            "0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304c00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e",
        ),
        (
            b"abc".to_vec(),
            "c30411768506ebe1c2871b1ee2e87d38df342317300a9b97a95ec6a8",
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            "f7df1165f033337be098e7d288ad6a2f74409d7a60b49c36642218de161b1f99f8c681e4afaf31a34db29fb763e3c28e",
            "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96",
        ),
        (
            long_message(),
            "9c02c2dc3614da6cf41c6d879f41da1acf811410650d334e1ebd9f93",
            "1e445bb84ebe5a0ecd4066b495cf9c92e94d5a91ab2477aa3d158ee86c5b6fd8",
            "62827fb7fb0dc574b53ee04f410f5c1f4dcccc94a8ce60f3f9259492ab4882b6bf7e75948c2a463a790af3d92498e637",
            "3d3f3b389e9fe6955f3169b4b3bf1f6714c17474f7b264adf8f09cd2683833b741e447c974898d54c794df24e69e59871ec3a8e3e25fa705b8ce06475d47885c",
        ),
    ];

    for (msg, k224, k256, k384, k512) in &cases {
        let mut h = super::new_legacy_keccak224();
        h.update(msg);
        assert_eq!(hex::encode(h.sum()), *k224);

        let mut h = super::new_legacy_keccak256();
        h.update(msg);
        assert_eq!(hex::encode(h.sum()), *k256);

        let mut h = super::new_legacy_keccak384();
        h.update(msg);
        assert_eq!(hex::encode(h.sum()), *k384);

        let mut h = super::new_legacy_keccak512();
        h.update(msg);
        assert_eq!(hex::encode(h.sum()), *k512);
    }
}

/// Golden vectors generated with the vendored OpenSSL 3.5.8 CLI
/// (`printf %s <msg> | openssl dgst -keccak-kmac-128`, etc.).
#[cfg(feature = "alloc")]
#[test]
fn openssl_keccak_kmac_kat() {
    let cases: [(Vec<u8>, &str, &str); 3] = [
        (
            b"".to_vec(),
            "83aa04c211dc19d16912571ed0a75130d36aebd58562dd080c1ea84a8c7d73f7",
            "700eb71ffd0c7eceb15c7eb439aa9cc7b1f8c28c358d0335f635b0249510b4bc0325d5d967108947bdf315f9b662db16a160e96877dc5e1479a942a98010802c",
        ),
        (
            b"abc".to_vec(),
            "3bcfe6e0471a2168f61c444843e32aea0a09ec15bd9155f169189147f98c11fc",
            "f4e4a2d747910716f38c8ec58a5a50f6b0ea4ebd1e4c92a19e9b36ae640580f1fda41b8b534dfc57a1a719528dadc28e3e6181daba9dc9595e459e249b2bcd95",
        ),
        (
            long_message(),
            "4863d51bc185ff2900b43b7ffd9540c17b5c2c290ca7e860bcff79e2ec90c0b6",
            "09eba6cb3a5c7d3a15c49ba83861634653795c24102b69e084b0a1e8b9f4ead9bde4dc8585e54d18d4c445ccca944368a5604f6060428255105df76ad942aa2d",
        ),
    ];

    for (msg, k128, k256) in &cases {
        let mut h = super::new_keccak_kmac128();
        h.update(msg);
        assert_eq!(hex::encode(h.sum()), *k128);

        let mut h = super::new_keccak_kmac256();
        h.update(msg);
        assert_eq!(hex::encode(h.sum()), *k256);
    }
}

/// Squeeze past the default output length; vectors from
/// `openssl dgst -keccak-kmac-128 -xoflen 64` (resp. `-keccak-kmac-256 -xoflen 16`).
#[cfg(feature = "alloc")]
#[test]
fn openssl_keccak_kmac_xof_kat() {
    let mut h = super::new_keccak_kmac128();
    h.update(b"");
    let mut out = [0u8; 64];
    h.finalize_xof().squeeze(&mut out);
    assert_eq!(
        hex::encode(out),
        "83aa04c211dc19d16912571ed0a75130d36aebd58562dd080c1ea84a8c7d73f7\
         e23dae72079f856934c8a344911d465547c012a6cfa9d8bdb64f32ad9575d8dc"
    );

    let mut h = super::new_keccak_kmac128();
    h.update(b"abc");
    let mut out = [0u8; 64];
    h.finalize_xof().squeeze(&mut out);
    assert_eq!(
        hex::encode(out),
        "3bcfe6e0471a2168f61c444843e32aea0a09ec15bd9155f169189147f98c11fc\
         43f93d66358897b6fefa253ae02fc193c1dae0d3a8c09734c5ef32e03676d920"
    );

    let mut h = super::new_keccak_kmac256();
    h.update(b"abc");
    let mut out = [0u8; 16];
    h.finalize_xof().squeeze(&mut out);
    assert_eq!(hex::encode(out), "f4e4a2d747910716f38c8ec58a5a50f6");
}

#[cfg(feature = "alloc")]
#[test]
fn cshake_reset_and_sum_preserve_domain_state() {
    use crate::hash::HashUser;

    let mut h = super::new_cshake128(b"fn", b"custom");
    h.update(b"prefix");
    let prefix_sum = h.sum();
    h.update(b"-suffix");
    let full_sum = h.sum();

    // Reset must restore the bytepad(N || S) prefix, not a blank sponge.
    h.reset();
    h.update(b"prefix");
    assert_eq!(h.sum(), prefix_sum);
    h.update(b"-suffix");
    assert_eq!(h.sum(), full_sum);
}

fn ref_shake128<const N: usize>(data: &[u8]) -> [u8; N] {
    use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};

    let mut h = sha3::Shake128::default();
    h.update(data);
    let mut out = [0u8; N];
    h.finalize_xof().read(&mut out);
    out
}

fn ref_shake256<const N: usize>(data: &[u8]) -> [u8; N] {
    use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};

    let mut h = sha3::Shake256::default();
    h.update(data);
    let mut out = [0u8; N];
    h.finalize_xof().read(&mut out);
    out
}

#[cfg(feature = "alloc")]
fn ref_cshake128<const N: usize>(n: &[u8], s: &[u8], data: &[u8]) -> [u8; N] {
    use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};

    let mut h = sha3::CShake128::from_core(sha3::CShake128Core::new_with_function_name(n, s));
    h.update(data);
    let mut out = [0u8; N];
    h.finalize_xof().read(&mut out);
    out
}

#[cfg(feature = "alloc")]
fn ref_cshake256<const N: usize>(n: &[u8], s: &[u8], data: &[u8]) -> [u8; N] {
    use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};

    let mut h = sha3::CShake256::from_core(sha3::CShake256Core::new_with_function_name(n, s));
    h.update(data);
    let mut out = [0u8; N];
    h.finalize_xof().read(&mut out);
    out
}

#[cfg(feature = "marshal")]
fn assert_marshal_roundtrip<H, const N: usize>(
    mut a: H,
    mut b: H,
    mut err_target: H,
    msg: &[u8],
    expected: &[u8],
    truncated_len: Option<usize>,
) where
    H: Hash<N> + crate::mac::hmac::Marshalable,
{
    use crate::error::CryptoError;

    let block_size = a.block_size();
    let prefix_len = 2 * block_size + 13;
    assert!(prefix_len > 2 * block_size);
    assert_ne!(prefix_len % block_size, 0);
    assert!(prefix_len < msg.len());

    a.update(&msg[..prefix_len]);
    let needed = a.marshal_size();
    let mut buf = [0u8; 512];
    assert_eq!(
        a.marshal_into(&mut buf[..needed - 1]),
        Err(CryptoError::BufferTooSmall)
    );
    let n = a.marshal_into(&mut buf).unwrap();
    assert_eq!(n, needed);

    let dirty = [0xFFu8; 512];
    b.update(&dirty[..3 * block_size + 5]);
    b.unmarshal_binary(&buf[..n]).unwrap();

    a.update(&msg[prefix_len..]);
    b.update(&msg[prefix_len..]);
    assert_eq!(a.finalize().as_slice(), expected);
    assert_eq!(b.finalize().as_slice(), expected);

    let mut bad_magic = buf;
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        err_target.unmarshal_binary(&bad_magic[..n]),
        Err(CryptoError::InvalidHashIdentifier)
    );
    let trunc = truncated_len.unwrap_or(n - 1);
    assert_eq!(
        err_target.unmarshal_binary(&buf[..trunc]),
        Err(CryptoError::InvalidHashState)
    );
}

#[test]
fn unified_constructors_and_default() {
    use super::{
        Keccak224, Keccak256, Keccak384, Keccak512, Sha3_224, Sha3_256, Sha3_384, Sha3_512,
        Shake128, Shake256,
    };

    let msg = b"the quick brown fox jumps over the lazy dog";

    let mut h = Sha3_224::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &sha3::Sha3_224::digest(msg)[..]);
    let mut d = Sha3_224::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &sha3::Sha3_224::digest(msg)[..]);

    let mut h = Sha3_256::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &sha3::Sha3_256::digest(msg)[..]);
    let mut d = Sha3_256::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &sha3::Sha3_256::digest(msg)[..]);

    let mut h = Sha3_384::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &sha3::Sha3_384::digest(msg)[..]);
    let mut d = Sha3_384::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &sha3::Sha3_384::digest(msg)[..]);

    let mut h = Sha3_512::new();
    h.update(msg);
    assert_eq!(h.finalize().as_slice(), &sha3::Sha3_512::digest(msg)[..]);
    let mut d = Sha3_512::default();
    d.update(msg);
    assert_eq!(d.finalize().as_slice(), &sha3::Sha3_512::digest(msg)[..]);

    let mut k = Keccak224::new();
    k.update(msg);
    assert_eq!(k.finalize().as_slice(), &sha3::Keccak224::digest(msg)[..]);
    let mut dk = Keccak224::default();
    dk.update(msg);
    assert_eq!(dk.finalize().as_slice(), &sha3::Keccak224::digest(msg)[..]);

    let mut k = Keccak256::new();
    k.update(msg);
    assert_eq!(k.finalize().as_slice(), &sha3::Keccak256::digest(msg)[..]);
    let mut dk = Keccak256::default();
    dk.update(msg);
    assert_eq!(dk.finalize().as_slice(), &sha3::Keccak256::digest(msg)[..]);

    let mut k = Keccak384::new();
    k.update(msg);
    assert_eq!(k.finalize().as_slice(), &sha3::Keccak384::digest(msg)[..]);
    let mut dk = Keccak384::default();
    dk.update(msg);
    assert_eq!(dk.finalize().as_slice(), &sha3::Keccak384::digest(msg)[..]);

    let mut k = Keccak512::new();
    k.update(msg);
    assert_eq!(k.finalize().as_slice(), &sha3::Keccak512::digest(msg)[..]);
    let mut dk = Keccak512::default();
    dk.update(msg);
    assert_eq!(dk.finalize().as_slice(), &sha3::Keccak512::digest(msg)[..]);

    let mut s128 = Shake128::new();
    s128.update(msg);
    assert_eq!(s128.finalize(), ref_shake128::<32>(msg));
    let mut ds128 = Shake128::default();
    ds128.update(msg);
    assert_eq!(
        ds128.finalize_xof().squeeze_array::<48>(),
        ref_shake128::<48>(msg)
    );

    let mut s256 = Shake256::new();
    s256.update(msg);
    assert_eq!(s256.finalize(), ref_shake256::<64>(msg));
    let mut ds256 = Shake256::default();
    ds256.update(msg);
    assert_eq!(
        ds256.finalize_xof().squeeze_array::<80>(),
        ref_shake256::<80>(msg)
    );

    #[cfg(feature = "alloc")]
    {
        use super::{CShake128, CShake256};

        // NIST SP 800-185 cSHAKE128 Sample #1 and cSHAKE256 Sample #3.
        let nist_input = [0x00u8, 0x01, 0x02, 0x03];
        let mut kat128 = CShake128::new(b"", b"Email Signature");
        kat128.update(&nist_input);
        assert_eq!(
            hex::encode(kat128.finalize()),
            "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5"
        );

        let mut kat256 = CShake256::new(b"", b"Email Signature");
        kat256.update(&nist_input);
        assert_eq!(
            hex::encode(kat256.finalize()),
            "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd1\
             64020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c"
        );

        let mut c128 = CShake128::new(b"fn", b"custom");
        c128.update(msg);
        assert_eq!(
            c128.finalize_xof().squeeze_array::<48>(),
            ref_cshake128::<48>(b"fn", b"custom", msg)
        );

        let mut c256 = CShake256::new(b"fn", b"custom");
        c256.update(msg);
        assert_eq!(
            c256.finalize_xof().squeeze_array::<64>(),
            ref_cshake256::<64>(b"fn", b"custom", msg)
        );
    }

    #[cfg(feature = "marshal")]
    {
        use crate::error::CryptoError;
        use crate::mac::hmac::Marshalable;

        // Long enough that 2 * max_rate (2 * 168 + 13 = 349) leaves > 1 full block suffix.
        let long_msg: [u8; 520] =
            core::array::from_fn(|i| (i.wrapping_mul(31).wrapping_add(13)) as u8);

        assert_marshal_roundtrip(
            Sha3_224::new(),
            Sha3_224::new(),
            Sha3_224::new(),
            &long_msg,
            &sha3::Sha3_224::digest(long_msg)[..],
            None,
        );
        assert_marshal_roundtrip(
            Sha3_256::new(),
            Sha3_256::new(),
            Sha3_256::new(),
            &long_msg,
            &sha3::Sha3_256::digest(long_msg)[..],
            None,
        );
        assert_marshal_roundtrip(
            Sha3_384::new(),
            Sha3_384::new(),
            Sha3_384::new(),
            &long_msg,
            &sha3::Sha3_384::digest(long_msg)[..],
            None,
        );
        assert_marshal_roundtrip(
            Sha3_512::new(),
            Sha3_512::new(),
            Sha3_512::new(),
            &long_msg,
            &sha3::Sha3_512::digest(long_msg)[..],
            None,
        );
        assert_marshal_roundtrip(
            Keccak256::new(),
            Keccak256::new(),
            Keccak256::new(),
            &long_msg,
            &sha3::Keccak256::digest(long_msg)[..],
            None,
        );
        assert_marshal_roundtrip(
            Shake128::new(),
            Shake128::new(),
            Shake128::new(),
            &long_msg,
            &ref_shake128::<32>(&long_msg),
            None,
        );
        assert_marshal_roundtrip(
            Shake256::new(),
            Shake256::new(),
            Shake256::new(),
            &long_msg,
            &ref_shake256::<64>(&long_msg),
            None,
        );

        #[cfg(feature = "alloc")]
        {
            use super::{CShake128, CShake256};

            assert_marshal_roundtrip(
                CShake128::new(b"fn", b"custom"),
                CShake128::new(b"other", b"dirty"),
                CShake128::new(b"fn", b"custom"),
                &long_msg,
                &ref_cshake128::<32>(b"fn", b"custom", &long_msg),
                Some(super::digest::MARSHALED_SIZE - 1),
            );
            assert_marshal_roundtrip(
                CShake256::new(b"fn", b"custom"),
                CShake256::new(b"other", b"dirty"),
                CShake256::new(b"fn", b"custom"),
                &long_msg,
                &ref_cshake256::<64>(b"fn", b"custom", &long_msg),
                Some(super::digest::MARSHALED_SIZE - 1),
            );
        }

        // Cross-domain magic (SHA3 vs Keccak) must be rejected.
        let mut h = Sha3_256::new();
        h.update(&long_msg[..2 * 136 + 13]);
        let mut buf = [0u8; 256];
        let n = h.marshal_into(&mut buf).unwrap();
        let mut wrong_domain = Keccak256::new();
        assert_eq!(
            wrong_domain.unmarshal_binary(&buf[..n]),
            Err(CryptoError::InvalidHashIdentifier)
        );
    }
}
