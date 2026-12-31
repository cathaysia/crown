#![cfg(feature = "alloc")]
mod utils;

use crown::core::{ExtendableOutput, Update, XofReader};
use crown::envelope::{EvpHash, EvpXof};
use crown::error::CryptoResult;
use crown::hash::{sha3, DynHash, HashUser};
use crown::hazmat::envelope::EvpHashHazmatExt;
#[cfg(feature = "legacy")]
use crown::legacy::envelope::EvpHashLegacyExt;

#[derive(Clone, Copy)]
enum HashVectorKind {
    Standard,
    ShakeMsg { is_128: bool },
    Sha1Or2Monte,
    Sha3Monte,
    ShakeMonte { is_128: bool },
}

fn run_standard_or_shake_msg(
    filename: &str,
    content: &str,
    hash_constructor: fn() -> CryptoResult<EvpHash>,
    shake_xof: Option<bool>,
) -> usize {
    let mut lines = content.lines();
    let mut file_count = 0usize;

    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(len_str) = line.strip_prefix("Len = ") {
            let len = len_str.parse::<usize>().unwrap();
            let mut msg = None;
            let mut expected_md = None;

            for line in lines.by_ref() {
                let line = line.trim();
                if line.is_empty() {
                    break;
                }
                if line.starts_with('#') {
                    continue;
                }

                if let Some(msg_hex) = line.strip_prefix("Msg = ") {
                    if len == 0 {
                        msg = Some(Vec::new());
                    } else {
                        let decoded = hex::decode(msg_hex).unwrap();
                        assert_eq!(
                            decoded.len() * 8,
                            len,
                            "{filename}: message length mismatch: expected {len} bits, got {} bytes",
                            decoded.len()
                        );
                        msg = Some(decoded);
                    }
                } else if let Some(md_hex) = line
                    .strip_prefix("MD = ")
                    .or_else(|| line.strip_prefix("Output = "))
                {
                    expected_md = Some(hex::decode(md_hex).unwrap());
                }
            }

            let msg = msg.unwrap_or_else(|| panic!("{filename}: Len = {len} missing Msg"));
            let expected_md =
                expected_md.unwrap_or_else(|| panic!("{filename}: Len = {len} missing MD/Output"));

            let mut hash = hash_constructor().unwrap();
            hash.update(&msg);
            let result = hash.sum();

            if let Some(is_128) = shake_xof {
                assert!(
                    result.len() >= expected_md.len(),
                    "{filename}: EvpHash digest shorter than expected SHAKE output"
                );
                assert_eq!(
                    &result[..expected_md.len()],
                    expected_md.as_slice(),
                    "EvpHash SHAKE prefix test failed for {filename} (Len={len})"
                );

                let mut xof = if is_128 {
                    EvpXof::new_shake128()
                } else {
                    EvpXof::new_shake256()
                };
                xof.update(&msg);
                let mut reader = xof.finalize_xof();
                let mut xof_out = vec![0u8; expected_md.len()];
                reader.squeeze(&mut xof_out);
                assert_eq!(
                    xof_out,
                    expected_md,
                    "EvpXof SHAKE test failed for {filename} (Len={len}): expected {}, got {}",
                    hex::encode(&expected_md),
                    hex::encode(&xof_out)
                );
            } else {
                assert_eq!(
                    result,
                    expected_md,
                    "hash test failed for {filename} (Len={len}): expected {}, got {}",
                    hex::encode(&expected_md),
                    hex::encode(&result)
                );
            }
            file_count += 1;
        }
    }

    file_count
}

fn parse_monte_seed_and_mds(filename: &str, content: &str) -> (Vec<u8>, Vec<(usize, Vec<u8>)>) {
    let mut seed = None;
    let mut cases = Vec::new();
    let mut cur_count = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some(s) = line.strip_prefix("Seed = ") {
            seed = Some(hex::decode(s).unwrap());
        } else if let Some(c) = line.strip_prefix("COUNT = ") {
            cur_count = Some(c.parse::<usize>().unwrap());
        } else if let Some(md) = line.strip_prefix("MD = ") {
            let count = cur_count
                .take()
                .unwrap_or_else(|| panic!("{filename}: MD without COUNT"));
            cases.push((count, hex::decode(md).unwrap()));
        }
    }

    let seed = seed.unwrap_or_else(|| panic!("{filename}: missing Seed"));
    (seed, cases)
}

/// NIST SHAVS §6.4 Monte Carlo test for SHA-1 and SHA-2 family.
fn run_sha1_or_2_monte(
    filename: &str,
    content: &str,
    hash_constructor: fn() -> CryptoResult<EvpHash>,
) -> usize {
    let (mut seed, cases) = parse_monte_seed_and_mds(filename, content);
    let mut hash = hash_constructor().unwrap();
    let digest_len = hash.size();
    assert_eq!(seed.len(), digest_len, "{filename}: seed length mismatch");

    let mut md0 = vec![0u8; digest_len];
    let mut md1 = vec![0u8; digest_len];
    let mut md2 = vec![0u8; digest_len];
    let mut out = vec![0u8; digest_len];

    for (j, (count, expected_md)) in cases.iter().enumerate() {
        assert_eq!(*count, j, "{filename}: unexpected COUNT {count}");
        md0.copy_from_slice(&seed);
        md1.copy_from_slice(&seed);
        md2.copy_from_slice(&seed);
        for _ in 3..1003 {
            hash.reset();
            hash.update(&md0);
            hash.update(&md1);
            hash.update(&md2);
            let n = hash.finalize_into(&mut out).unwrap();
            assert_eq!(n, digest_len);
            core::mem::swap(&mut md0, &mut md1);
            core::mem::swap(&mut md1, &mut md2);
            md2.copy_from_slice(&out);
        }
        seed.copy_from_slice(&md2);
        assert_eq!(
            &seed,
            expected_md,
            "{filename}: SHA-1/2 Monte mismatch at COUNT = {count}: expected {}, got {}",
            hex::encode(expected_md),
            hex::encode(&seed)
        );
    }

    cases.len()
}

/// NIST SHA3VS §6.2.3 Monte Carlo test for SHA-3 family.
fn run_sha3_monte(
    filename: &str,
    content: &str,
    hash_constructor: fn() -> CryptoResult<EvpHash>,
) -> usize {
    let (mut md, cases) = parse_monte_seed_and_mds(filename, content);
    let mut hash = hash_constructor().unwrap();
    let digest_len = hash.size();
    assert_eq!(md.len(), digest_len, "{filename}: seed length mismatch");

    let mut out = vec![0u8; digest_len];
    for (j, (count, expected_md)) in cases.iter().enumerate() {
        assert_eq!(*count, j, "{filename}: unexpected COUNT {count}");
        for _ in 0..1000 {
            hash.reset();
            hash.update(&md);
            let n = hash.finalize_into(&mut out).unwrap();
            assert_eq!(n, digest_len);
            md.copy_from_slice(&out);
        }
        assert_eq!(
            &md,
            expected_md,
            "{filename}: SHA-3 Monte mismatch at COUNT = {count}: expected {}, got {}",
            hex::encode(expected_md),
            hex::encode(&md)
        );
    }

    cases.len()
}

/// NIST SHA3VS §6.3.4 variable-output Monte Carlo test for SHAKE128 / SHAKE256.
fn run_shake_monte(filename: &str, content: &str, is_128: bool) -> usize {
    let mut min_bits = None;
    let mut max_bits = None;
    let mut init_msg = None;
    let mut cases: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut cur_count = None;
    let mut cur_outlen = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(v) = line
            .strip_prefix("[Minimum Output Length (bits) = ")
            .and_then(|s| s.strip_suffix(']'))
        {
            min_bits = Some(v.parse::<usize>().unwrap());
        } else if let Some(v) = line
            .strip_prefix("[Maximum Output Length (bits) = ")
            .and_then(|s| s.strip_suffix(']'))
        {
            max_bits = Some(v.parse::<usize>().unwrap());
        } else if let Some(m) = line.strip_prefix("Msg = ") {
            init_msg = Some(hex::decode(m).unwrap());
        } else if let Some(c) = line.strip_prefix("COUNT = ") {
            cur_count = Some(c.parse::<usize>().unwrap());
        } else if let Some(l) = line.strip_prefix("Outputlen = ") {
            cur_outlen = Some(l.parse::<usize>().unwrap());
        } else if let Some(o) = line.strip_prefix("Output = ") {
            let count = cur_count
                .take()
                .unwrap_or_else(|| panic!("{filename}: Output without COUNT"));
            let outlen = cur_outlen
                .take()
                .unwrap_or_else(|| panic!("{filename}: Output without Outputlen"));
            cases.push((count, outlen, hex::decode(o).unwrap()));
        }
    }

    let min_bits = min_bits.unwrap_or_else(|| panic!("{filename}: missing min output len"));
    let max_bits = max_bits.unwrap_or_else(|| panic!("{filename}: missing max output len"));
    assert_eq!(min_bits % 8, 0);
    assert_eq!(max_bits % 8, 0);
    let min_out_bytes = min_bits / 8;
    let max_out_bytes = max_bits / 8;
    let range = max_out_bytes - min_out_bytes + 1;

    let mut output = init_msg.unwrap_or_else(|| panic!("{filename}: missing Msg"));
    let mut output_len = max_out_bytes;
    let mut out_buf = vec![0u8; max_out_bytes];

    for (j, (count, exp_len_bits, exp_out)) in cases.iter().enumerate() {
        assert_eq!(*count, j, "{filename}: unexpected COUNT {count}");
        let mut last_len = 0usize;
        for _ in 0..1000 {
            let mut msg_in = [0u8; 16];
            let take = output.len().min(16);
            msg_in[..take].copy_from_slice(&output[..take]);
            last_len = output_len;
            let slice = &mut out_buf[..output_len];
            if is_128 {
                let mut h = sha3::new_shake128();
                h.update(&msg_in);
                h.finalize_xof().squeeze(slice);
            } else {
                let mut h = sha3::new_shake256();
                h.update(&msg_in);
                h.finalize_xof().squeeze(slice);
            }
            output.clear();
            output.extend_from_slice(slice);
            let rightmost =
                u16::from_be_bytes([output[output_len - 2], output[output_len - 1]]) as usize;
            output_len = min_out_bytes + (rightmost % range);
        }
        assert_eq!(
            last_len * 8,
            *exp_len_bits,
            "{filename}: SHAKE Monte output length mismatch at COUNT = {count}"
        );
        assert_eq!(
            &output,
            exp_out,
            "{filename}: SHAKE Monte output mismatch at COUNT = {count}: expected {}, got {}",
            hex::encode(exp_out),
            hex::encode(&output)
        );
    }

    cases.len()
}

#[test]
fn test_pyca_hash_vectors() {
    const BASE_DIR: &str = "tests/cryptography/vectors/cryptography_vectors/hashes";
    #[allow(clippy::type_complexity)]
    const FILES: &[(&str, fn() -> CryptoResult<EvpHash>, HashVectorKind)] = &[
        #[cfg(feature = "legacy")]
        (
            "MD5/rfc-1321.txt",
            EvpHash::new_md5,
            HashVectorKind::Standard,
        ),
        ("SM3/oscca.txt", EvpHash::new_sm3, HashVectorKind::Standard),
        (
            "SHA1/SHA1LongMsg.rsp",
            EvpHash::new_sha1,
            HashVectorKind::Standard,
        ),
        (
            "SHA1/SHA1Monte.rsp",
            EvpHash::new_sha1,
            HashVectorKind::Sha1Or2Monte,
        ),
        (
            "SHA1/SHA1ShortMsg.rsp",
            EvpHash::new_sha1,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA224LongMsg.rsp",
            EvpHash::new_sha224,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA224Monte.rsp",
            EvpHash::new_sha224,
            HashVectorKind::Sha1Or2Monte,
        ),
        (
            "SHA2/SHA224ShortMsg.rsp",
            EvpHash::new_sha224,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA256LongMsg.rsp",
            EvpHash::new_sha256,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA256Monte.rsp",
            EvpHash::new_sha256,
            HashVectorKind::Sha1Or2Monte,
        ),
        (
            "SHA2/SHA256ShortMsg.rsp",
            EvpHash::new_sha256,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA384LongMsg.rsp",
            EvpHash::new_sha384,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA384Monte.rsp",
            EvpHash::new_sha384,
            HashVectorKind::Sha1Or2Monte,
        ),
        (
            "SHA2/SHA384ShortMsg.rsp",
            EvpHash::new_sha384,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA512LongMsg.rsp",
            EvpHash::new_sha512,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA512Monte.rsp",
            EvpHash::new_sha512,
            HashVectorKind::Sha1Or2Monte,
        ),
        (
            "SHA2/SHA512ShortMsg.rsp",
            EvpHash::new_sha512,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA512_224LongMsg.rsp",
            EvpHash::new_sha512_224,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA512_224Monte.rsp",
            EvpHash::new_sha512_224,
            HashVectorKind::Sha1Or2Monte,
        ),
        (
            "SHA2/SHA512_224ShortMsg.rsp",
            EvpHash::new_sha512_224,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA512_256LongMsg.rsp",
            EvpHash::new_sha512_256,
            HashVectorKind::Standard,
        ),
        (
            "SHA2/SHA512_256Monte.rsp",
            EvpHash::new_sha512_256,
            HashVectorKind::Sha1Or2Monte,
        ),
        (
            "SHA2/SHA512_256ShortMsg.rsp",
            EvpHash::new_sha512_256,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_224LongMsg.rsp",
            EvpHash::new_sha3_224,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_224Monte.rsp",
            EvpHash::new_sha3_224,
            HashVectorKind::Sha3Monte,
        ),
        (
            "SHA3/SHA3_224ShortMsg.rsp",
            EvpHash::new_sha3_224,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_256LongMsg.rsp",
            EvpHash::new_sha3_256,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_256Monte.rsp",
            EvpHash::new_sha3_256,
            HashVectorKind::Sha3Monte,
        ),
        (
            "SHA3/SHA3_256ShortMsg.rsp",
            EvpHash::new_sha3_256,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_384LongMsg.rsp",
            EvpHash::new_sha3_384,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_384Monte.rsp",
            EvpHash::new_sha3_384,
            HashVectorKind::Sha3Monte,
        ),
        (
            "SHA3/SHA3_384ShortMsg.rsp",
            EvpHash::new_sha3_384,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_512LongMsg.rsp",
            EvpHash::new_sha3_512,
            HashVectorKind::Standard,
        ),
        (
            "SHA3/SHA3_512Monte.rsp",
            EvpHash::new_sha3_512,
            HashVectorKind::Sha3Monte,
        ),
        (
            "SHA3/SHA3_512ShortMsg.rsp",
            EvpHash::new_sha3_512,
            HashVectorKind::Standard,
        ),
        (
            "SHAKE/SHAKE128LongMsg.rsp",
            EvpHash::new_shake128,
            HashVectorKind::ShakeMsg { is_128: true },
        ),
        (
            "SHAKE/SHAKE128Monte.rsp",
            EvpHash::new_shake128,
            HashVectorKind::ShakeMonte { is_128: true },
        ),
        (
            "SHAKE/SHAKE128ShortMsg.rsp",
            EvpHash::new_shake128,
            HashVectorKind::ShakeMsg { is_128: true },
        ),
        (
            "SHAKE/SHAKE256LongMsg.rsp",
            EvpHash::new_shake256,
            HashVectorKind::ShakeMsg { is_128: false },
        ),
        (
            "SHAKE/SHAKE256Monte.rsp",
            EvpHash::new_shake256,
            HashVectorKind::ShakeMonte { is_128: false },
        ),
        (
            "SHAKE/SHAKE256ShortMsg.rsp",
            EvpHash::new_shake256,
            HashVectorKind::ShakeMsg { is_128: false },
        ),
        (
            "blake2/blake2b.txt",
            || EvpHash::new_blake2b(None, 64),
            HashVectorKind::Standard,
        ),
        (
            "blake2/blake2s.txt",
            || EvpHash::new_blake2s(None, 32),
            HashVectorKind::Standard,
        ),
    ];

    for &(filename, hash_constructor, kind) in FILES {
        let content = std::fs::read_to_string(format!("{BASE_DIR}/{filename}")).unwrap();
        let file_count = match kind {
            HashVectorKind::Standard => {
                run_standard_or_shake_msg(filename, &content, hash_constructor, None)
            }
            HashVectorKind::ShakeMsg { is_128 } => {
                run_standard_or_shake_msg(filename, &content, hash_constructor, Some(is_128))
            }
            HashVectorKind::Sha1Or2Monte => {
                let n = run_sha1_or_2_monte(filename, &content, hash_constructor);
                assert_eq!(n, 100, "{filename}: expected 100 Monte Carlo checkpoints");
                n
            }
            HashVectorKind::Sha3Monte => {
                let n = run_sha3_monte(filename, &content, hash_constructor);
                assert_eq!(n, 100, "{filename}: expected 100 Monte Carlo checkpoints");
                n
            }
            HashVectorKind::ShakeMonte { is_128 } => {
                let n = run_shake_monte(filename, &content, is_128);
                assert_eq!(n, 100, "{filename}: expected 100 Monte Carlo checkpoints");
                n
            }
        };
        assert!(
            file_count > 0,
            "{filename}: silently executed 0 test vectors!"
        );
    }
}

/// The `VariableOut` files drive SHAKE with a per-case output length, so they
/// use the XOF interface (`ExtendableOutput` / `XofReader`) rather than `EvpHash`.
#[test]
fn test_pyca_shake_variable_out() {
    const BASE_DIR: &str = "tests/cryptography/vectors/cryptography_vectors/hashes";
    let files = [
        ("SHAKE/SHAKE128VariableOut.rsp", true),
        ("SHAKE/SHAKE256VariableOut.rsp", false),
    ];

    for (filename, use_128) in files {
        let content = std::fs::read_to_string(format!("{BASE_DIR}/{filename}")).unwrap();
        let mut file_checked = 0usize;
        for v in utils::parse_vectors(&content) {
            if v.field(&["msg"]).is_none() && v.field(&["output"]).is_none() {
                continue;
            }
            let msg = v.field(&["msg"]).expect("missing Msg field");
            let output = v.field(&["output"]).expect("missing Output field");
            let out_len_bits = v
                .int_field(&["outputlen"])
                .expect("missing Outputlen field");
            assert_eq!(
                out_len_bits % 8,
                0,
                "{filename}: non-byte-aligned Outputlen {out_len_bits}"
            );
            let out_len = out_len_bits as usize / 8;
            assert_eq!(output.len(), out_len, "{filename}: Outputlen mismatch");

            let mut out = vec![0u8; out_len];
            if use_128 {
                let mut h = sha3::new_shake128();
                h.update(msg);
                h.finalize_xof().squeeze(&mut out);
            } else {
                let mut h = sha3::new_shake256();
                h.update(msg);
                h.finalize_xof().squeeze(&mut out);
            }
            assert_eq!(
                hex::encode(&out),
                hex::encode(output),
                "{filename}: SHAKE output for {}",
                hex::encode(msg)
            );
            file_checked += 1;
        }
        assert!(
            file_checked > 1000,
            "{filename}: only {file_checked} variable-output vectors verified"
        );
    }
}
