use crate::args::{ArgsHash, HashAlgorithm};
use crate::utils::read_file;
use anyhow::Context;
use crown::{
    core::Update, envelope::EvpHash, hazmat::envelope::EvpHashHazmatExt,
    legacy::envelope::EvpHashLegacyExt,
};
use rayon::prelude::*;
use std::collections::BTreeMap;

macro_rules! create_hasher_match {
    (
        $hash:expr, $use_hmac:expr, $key:expr, $length:expr,
        normal: [$(($variant:ident, $method:ident, $hmac_method:ident)),* $(,)?],
        blake_fixed: [$(($blake_variant:ident, $blake_method:ident, $size:expr)),* $(,)?],
        blake_variable: [$(($var_variant:ident, $var_method:ident, $default_len:expr)),* $(,)?] $(,)?
    ) => {
        match $hash {
            $(
                HashAlgorithm::$variant => {
                    if $use_hmac {
                        let k = $key.ok_or_else(|| anyhow::anyhow!("--key is required when --hmac is enabled"))?;
                        Ok(EvpHash::$hmac_method(k)?)
                    } else {
                        Ok(EvpHash::$method()?)
                    }
                }
            )*
            $(
                HashAlgorithm::$blake_variant => Ok(EvpHash::$blake_method($key, $size)?),
            )*
            $(
                HashAlgorithm::$var_variant => Ok(EvpHash::$var_method($key, $length.unwrap_or($default_len))?),
            )*
        }
    };
}

pub fn run_hash(args_hash: ArgsHash) -> anyhow::Result<()> {
    let ArgsHash {
        algorithm,
        files,
        hmac,
        key,
        length,
        ..
    } = args_hash;

    let key = if hmac {
        let raw = key
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--key is required when --hmac is enabled"))?;
        Some(hex::decode(raw).context("invalid hex --key for HMAC")?)
    } else {
        None
    };

    calc_and_output_hash(algorithm, files, hmac, key.as_deref(), Some(length))
}

pub fn create_hasher(
    hash: HashAlgorithm,
    use_hmac: bool,
    key: Option<&[u8]>,
    length: Option<usize>,
) -> anyhow::Result<EvpHash> {
    if use_hmac && key.is_none() {
        anyhow::bail!("--key is required when --hmac is enabled");
    }

    create_hasher_match!(
        hash, use_hmac, key, length,
        normal: [
            (Md2, new_md2, new_md2_hmac),
            (Md4, new_md4, new_md4_hmac),
            (Md5, new_md5, new_md5_hmac),
            (Sha1, new_sha1, new_sha1_hmac),
            (Sha224, new_sha224, new_sha224_hmac),
            (Sha256, new_sha256, new_sha256_hmac),
            (Sha384, new_sha384, new_sha384_hmac),
            (Sha512, new_sha512, new_sha512_hmac),
            (Sha512224, new_sha512_224, new_sha512_224_hmac),
            (Sha512256, new_sha512_256, new_sha512_256_hmac),
            (Sha3224, new_sha3_224, new_sha3_224_hmac),
            (Sha3256, new_sha3_256, new_sha3_256_hmac),
            (Sha3384, new_sha3_384, new_sha3_384_hmac),
            (Sha3512, new_sha3_512, new_sha3_512_hmac),
            (Shake128, new_shake128, new_shake128_hmac),
            (Shake256, new_shake256, new_shake256_hmac),
            (Sm3, new_sm3, new_sm3_hmac),
            (Md5Sha1, new_md5_sha1, new_md5_sha1_hmac),
            (Ripemd160, new_ripemd160, new_ripemd160_hmac),
            (Mdc2, new_mdc2, new_mdc2_hmac),
            (Whirlpool, new_whirlpool, new_whirlpool_hmac),
        ],
        blake_fixed: [
            (Blake2b256, new_blake2b, 32),
            (Blake2b384, new_blake2b, 48),
            (Blake2b512, new_blake2b, 64),
            (Blake2s128, new_blake2s, 16),
            (Blake2s256, new_blake2s, 32),
        ],
        blake_variable: [
            (Blake2b, new_blake2b, 64),
            (Blake2s, new_blake2s, 32),
        ],
    )
}

pub(crate) fn calc_and_output_hash(
    algorithm: HashAlgorithm,
    files: Vec<String>,
    use_hmac: bool,
    key: Option<&[u8]>,
    length: Option<usize>,
) -> anyhow::Result<()> {
    let mut first_err: Option<anyhow::Error> = None;

    rayon::scope(|s| {
        let (tx, rx) = std::sync::mpsc::channel();
        s.spawn(move |_| {
            files
                .into_iter()
                .enumerate()
                .par_bridge()
                .for_each(|(i, path)| {
                    let result = (|| -> anyhow::Result<String> {
                        let c = read_file(&path)
                            .with_context(|| format!("failed to read file: {path}"))?;
                        let mut hasher = create_hasher(algorithm, use_hmac, key, length)?;
                        hasher.update(c.as_ref());
                        Ok(hex::encode(hasher.sum()))
                    })();
                    let _ = tx.send((i, path, result));
                });
        });

        let mut buffer = BTreeMap::new();
        let mut expected = 0;
        while let Ok((i, path, result)) = rx.recv() {
            buffer.insert(i, (path, result));
            while let Some((path, result)) = buffer.remove(&expected) {
                expected += 1;
                match result {
                    Ok(hex) => println!("{hex} {path}"),
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }
        for (_, (path, result)) in buffer {
            match result {
                Ok(hex) => println!("{hex} {path}"),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
    });

    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}
