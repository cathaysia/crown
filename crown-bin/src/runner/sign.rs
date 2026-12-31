use crate::args::{ArgsSign, SignAlgorithm};
use crate::utils::pki::FileRng;

fn read_required_input(input: Option<&String>) -> anyhow::Result<Vec<u8>> {
    let path = input.ok_or_else(|| anyhow::anyhow!("--input is required"))?;
    Ok(std::fs::read(path)?)
}

fn read_required_signature(signature: Option<&String>) -> anyhow::Result<Vec<u8>> {
    let path = signature.ok_or_else(|| anyhow::anyhow!("--signature is required"))?;
    Ok(std::fs::read(path)?)
}

pub fn run_sign(args: ArgsSign) -> anyhow::Result<()> {
    let op = args.op.to_lowercase();
    match (args.algorithm, op.as_str()) {
        (SignAlgorithm::Ed25519, "keygen") => {
            use crown::ed25519::Ed25519PrivateKey;
            let sk = Ed25519PrivateKey::generate(&mut FileRng)?;
            let pk = sk.public_key();
            println!("secret={}", hex::encode(sk.to_bytes().as_slice()));
            println!("public={}", hex::encode(pk.as_bytes()));
        }
        (SignAlgorithm::Ed25519, "sign") => {
            use crown::ed25519::Ed25519PrivateKey;
            let sk_bytes = zeroize::Zeroizing::new(hex::decode(&args.key)?);
            let sk = Ed25519PrivateKey::from_slice(&sk_bytes)
                .map_err(|_| anyhow::anyhow!("Ed25519 secret key must be 32 bytes"))?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig = sk.sign(&msg);
            match &args.signature {
                Some(path) => std::fs::write(path, sig.as_bytes())?,
                None => println!("{}", hex::encode(sig.as_bytes())),
            }
        }
        (SignAlgorithm::Ed25519, "verify") => {
            use crown::ed25519::{Ed25519PublicKey, Ed25519Signature};
            let pk_bytes = hex::decode(&args.key)?;
            let pk = Ed25519PublicKey::from_slice(&pk_bytes)
                .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig_raw = read_required_signature(args.signature.as_ref())?;
            let sig = Ed25519Signature::from_slice(&sig_raw)
                .map_err(|_| anyhow::anyhow!("Ed25519 signature must be 64 bytes"))?;
            let ok = pk.verify_strict(&msg, &sig).is_ok();
            println!("{}", if ok { "OK" } else { "FAILURE" });
            if !ok {
                std::process::exit(1);
            }
        }
        (SignAlgorithm::Ed448, "keygen") => {
            use crown::ed448::Ed448PrivateKey;
            let sk = Ed448PrivateKey::generate(&mut FileRng)?;
            let pk = sk.public_key();
            println!("secret={}", hex::encode(sk.to_bytes().as_slice()));
            println!("public={}", hex::encode(pk.as_bytes()));
        }
        (SignAlgorithm::Ed448, "sign") => {
            use crown::ed448::Ed448PrivateKey;
            let sk_bytes = zeroize::Zeroizing::new(hex::decode(&args.key)?);
            let sk = Ed448PrivateKey::from_slice(&sk_bytes)
                .map_err(|_| anyhow::anyhow!("Ed448 secret key must be 57 bytes"))?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig = sk.sign(&msg, b"")?;
            match &args.signature {
                Some(path) => std::fs::write(path, sig.as_bytes())?,
                None => println!("{}", hex::encode(sig.as_bytes())),
            }
        }
        (SignAlgorithm::Ed448, "verify") => {
            use crown::ed448::{Ed448PublicKey, Ed448Signature};
            let pk_bytes = hex::decode(&args.key)?;
            let pk = Ed448PublicKey::from_slice(&pk_bytes)
                .map_err(|_| anyhow::anyhow!("Ed448 public key must be 57 bytes"))?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig_raw = read_required_signature(args.signature.as_ref())?;
            let sig = Ed448Signature::from_slice(&sig_raw)
                .map_err(|_| anyhow::anyhow!("Ed448 signature must be 114 bytes"))?;
            let ok = pk.verify_strict(&msg, b"", &sig).is_ok();
            println!("{}", if ok { "OK" } else { "FAILURE" });
            if !ok {
                std::process::exit(1);
            }
        }
        (SignAlgorithm::MlDsa44 | SignAlgorithm::MlDsa65 | SignAlgorithm::MlDsa87, "keygen") => {
            use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
            let variant = match args.algorithm {
                SignAlgorithm::MlDsa44 => MlDsaVariant::MlDsa44,
                SignAlgorithm::MlDsa65 => MlDsaVariant::MlDsa65,
                _ => MlDsaVariant::MlDsa87,
            };
            let mut seed = [0u8; 32];
            crown::rng::fill_os_random(&mut seed)?;
            let sk = MlDsaPrivateKey::from_seed(variant, &seed)?;
            let pk = sk.public_key();
            println!("seed={}", hex::encode(seed));
            println!("public={}", hex::encode(pk.to_bytes()));
            println!("secret={}", hex::encode(sk.to_bytes()));
        }
        (SignAlgorithm::MlDsa44 | SignAlgorithm::MlDsa65 | SignAlgorithm::MlDsa87, "sign") => {
            use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
            let variant = match args.algorithm {
                SignAlgorithm::MlDsa44 => MlDsaVariant::MlDsa44,
                SignAlgorithm::MlDsa65 => MlDsaVariant::MlDsa65,
                _ => MlDsaVariant::MlDsa87,
            };
            let sk_bytes = zeroize::Zeroizing::new(hex::decode(&args.key)?);
            let sk = MlDsaPrivateKey::from_bytes(variant, &sk_bytes)?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig = sk.sign(&msg, b"", None)?;
            match &args.signature {
                Some(path) => std::fs::write(path, sig)?,
                None => println!("{}", hex::encode(sig)),
            }
        }
        (SignAlgorithm::MlDsa44 | SignAlgorithm::MlDsa65 | SignAlgorithm::MlDsa87, "verify") => {
            use crown::ml_dsa::{MlDsaPublicKey, MlDsaVariant};
            let variant = match args.algorithm {
                SignAlgorithm::MlDsa44 => MlDsaVariant::MlDsa44,
                SignAlgorithm::MlDsa65 => MlDsaVariant::MlDsa65,
                _ => MlDsaVariant::MlDsa87,
            };
            let pk_bytes = hex::decode(&args.key)?;
            let pk = MlDsaPublicKey::from_bytes(variant, &pk_bytes)?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig = read_required_signature(args.signature.as_ref())?;
            let ok = match pk.verify(&msg, b"", &sig) {
                Ok(()) => true,
                Err(crown::error::CryptoError::AuthenticationFailed) => false,
                Err(e) => return Err(e.into()),
            };
            println!("{}", if ok { "OK" } else { "FAILURE" });
            if !ok {
                std::process::exit(1);
            }
        }
        (
            SignAlgorithm::SlhDsaSha2128s
            | SignAlgorithm::SlhDsaSha2128f
            | SignAlgorithm::SlhDsaShake128s
            | SignAlgorithm::SlhDsaShake128f,
            "keygen",
        ) => {
            use crown::slh_dsa::SlhDsaPrivateKey;
            let variant = slh_variant(args.algorithm);
            let mut seed = [0u8; 48]; // 3n for n=16
            crown::rng::fill_os_random(&mut seed)?;
            let sk = SlhDsaPrivateKey::from_seed(variant, &seed)?;
            let pk = sk.public_key();
            println!("seed={}", hex::encode(seed));
            println!("public={}", hex::encode(pk.to_bytes()));
            println!("secret={}", hex::encode(sk.to_bytes()));
        }
        (
            SignAlgorithm::SlhDsaSha2128s
            | SignAlgorithm::SlhDsaSha2128f
            | SignAlgorithm::SlhDsaShake128s
            | SignAlgorithm::SlhDsaShake128f,
            "sign",
        ) => {
            use crown::slh_dsa::SlhDsaPrivateKey;
            let variant = slh_variant(args.algorithm);
            let sk_bytes = zeroize::Zeroizing::new(hex::decode(&args.key)?);
            let sk = SlhDsaPrivateKey::from_bytes(variant, &sk_bytes)?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig = sk.sign(&msg, b"", false)?;
            match &args.signature {
                Some(path) => std::fs::write(path, sig)?,
                None => println!("{}", hex::encode(sig)),
            }
        }
        (
            SignAlgorithm::SlhDsaSha2128s
            | SignAlgorithm::SlhDsaSha2128f
            | SignAlgorithm::SlhDsaShake128s
            | SignAlgorithm::SlhDsaShake128f,
            "verify",
        ) => {
            use crown::slh_dsa::SlhDsaPublicKey;
            let variant = slh_variant(args.algorithm);
            let pk_bytes = hex::decode(&args.key)?;
            let pk = SlhDsaPublicKey::from_bytes(variant, &pk_bytes)?;
            let msg = read_required_input(args.input.as_ref())?;
            let sig = read_required_signature(args.signature.as_ref())?;
            let ok = match pk.verify(&msg, b"", &sig, false) {
                Ok(()) => true,
                Err(crown::error::CryptoError::AuthenticationFailed) => false,
                Err(e) => return Err(e.into()),
            };
            println!("{}", if ok { "OK" } else { "FAILURE" });
            if !ok {
                std::process::exit(1);
            }
        }
        _ => anyhow::bail!("unsupported algorithm/op"),
    }
    Ok(())
}

fn slh_variant(a: crate::args::SignAlgorithm) -> crown::slh_dsa::SlhDsaVariant {
    use crown::slh_dsa::SlhDsaVariant;
    match a {
        crate::args::SignAlgorithm::SlhDsaSha2128s => SlhDsaVariant::Sha2_128s,
        crate::args::SignAlgorithm::SlhDsaSha2128f => SlhDsaVariant::Sha2_128f,
        crate::args::SignAlgorithm::SlhDsaShake128s => SlhDsaVariant::Shake_128s,
        _ => SlhDsaVariant::Shake_128f,
    }
}
