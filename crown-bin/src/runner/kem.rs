use crate::args::{ArgsKem, KemAlgorithm};

fn variant_of(a: KemAlgorithm) -> crown::ml_kem::MlKemVariant {
    match a {
        KemAlgorithm::MlKem512 => crown::ml_kem::MlKemVariant::MlKem512,
        KemAlgorithm::MlKem768 => crown::ml_kem::MlKemVariant::MlKem768,
        KemAlgorithm::MlKem1024 => crown::ml_kem::MlKemVariant::MlKem1024,
    }
}

pub fn run_kem(args: ArgsKem) -> anyhow::Result<()> {
    use crown::ml_kem::{MlKemPrivateKey, MlKemPublicKey};
    let variant = variant_of(args.algorithm);
    match args.op.to_lowercase().as_str() {
        "keygen" => {
            let seed = hex::decode(&args.key)?;
            let s: [u8; 64] = seed
                .try_into()
                .map_err(|_| anyhow::anyhow!("ML-KEM seed must be 64 bytes"))?;
            let sk = MlKemPrivateKey::from_seed(variant, &s)?;
            let pk = sk.public_key();
            println!("public={}", hex::encode(pk.to_bytes()));
            println!("secret={}", hex::encode(sk.to_bytes()));
        }
        "encaps" => {
            let pk_bytes = hex::decode(&args.public)?;
            let pk = MlKemPublicKey::from_bytes(variant, &pk_bytes)?;
            let (ct, ss) = if args.message.is_empty() {
                pk.encapsulate(&mut crate::utils::pki::FileRng)?
            } else {
                let mb = hex::decode(&args.message)?;
                let m: [u8; 32] = mb
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("message must be 32 bytes"))?;
                pk.encapsulate_deterministic(&m)?
            };
            match &args.output {
                Some(path) => std::fs::write(path, &ct)?,
                None => println!("ciphertext={}", hex::encode(&ct)),
            }
            println!("shared_secret={}", hex::encode(ss.as_bytes()));
        }
        "decaps" => {
            let sk_bytes = hex::decode(&args.key)?;
            let sk = MlKemPrivateKey::from_bytes(variant, &sk_bytes)?;
            let ct = match &args.input {
                Some(path) => std::fs::read(path)?,
                None => hex::decode(&args.public)?,
            };
            let ss = sk.decapsulate(&ct)?;
            println!("shared_secret={}", hex::encode(ss.as_bytes()));
        }
        _ => anyhow::bail!("op must be keygen|encaps|decaps"),
    }
    Ok(())
}
