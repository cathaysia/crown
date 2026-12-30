use crate::args::ArgsKdf;

pub fn run_kdf(args: ArgsKdf) -> anyhow::Result<()> {
    let ArgsKdf {
        algorithm,
        password,
        salt,
        iterations,
        length,
        out_file,
        hex,
        base64,
        secret,
        label,
        kdf_type,
        id,
        srtp_label,
    } = args;

    let password_bytes = password.as_bytes();
    let salt_bytes = salt.as_bytes();
    let secret_bytes: Vec<u8> = match &secret {
        Some(s) => hex::decode(s)?,
        None => password_bytes.to_vec(),
    };

    let derived_key = match algorithm {
        crate::args::KdfAlgorithm::Pbkdf2 => crown::password::pbkdf2::key(
            password_bytes,
            salt_bytes,
            iterations,
            length,
            crown::hash::sha256::new256,
        ),
        crate::args::KdfAlgorithm::Scrypt => {
            crown::password::scrypt::key(password_bytes, salt_bytes, 14, 8, 1, length)?
        }
        crate::args::KdfAlgorithm::Argon2 => crown::password::argon2::id_key(
            password_bytes,
            salt_bytes,
            iterations,
            65536,
            1,
            length as u32,
        )?,
        crate::args::KdfAlgorithm::Hkdf => {
            let mut output = vec![0u8; length];
            crown::kdf::hkdf::derive(
                crown::hash::sha256::new256,
                password_bytes,
                salt_bytes,
                &[],
                &mut output,
            )?;
            output
        }
        crate::args::KdfAlgorithm::Bcrypt => {
            let cost = (iterations as f64).log2().round() as u32;
            crown::password::bcrypt::generate_from_password(password_bytes, cost)?
        }
        crate::args::KdfAlgorithm::Pbkdf1 => crown::legacy::kdf::pbkdf1::derive(
            crown::envelope::EvpHash::new_sha256,
            password_bytes,
            salt_bytes,
            iterations as u64,
            length,
        )?,
        crate::args::KdfAlgorithm::Tls1Prf => crown::hazmat::kdf::tls1_prf::derive(
            crown::envelope::EvpHash::new_sha256_hmac,
            &secret_bytes,
            label.as_bytes(),
            length,
        )?,
        crate::args::KdfAlgorithm::Sskdf => crown::hazmat::kdf::sskdf::derive_hash(
            crown::envelope::EvpHash::new_sha256,
            &secret_bytes,
            label.as_bytes(),
            length,
        )?,
        crate::args::KdfAlgorithm::SshKdf => {
            let typ = match kdf_type.chars().next().unwrap_or('A') {
                'B' | 'b' => crown::hazmat::kdf::sshkdf::SshKdfType::B,
                'C' | 'c' => crown::hazmat::kdf::sshkdf::SshKdfType::C,
                'D' | 'd' => crown::hazmat::kdf::sshkdf::SshKdfType::D,
                'E' | 'e' => crown::hazmat::kdf::sshkdf::SshKdfType::E,
                'F' | 'f' => crown::hazmat::kdf::sshkdf::SshKdfType::F,
                _ => crown::hazmat::kdf::sshkdf::SshKdfType::A,
            };
            // password = shared secret K, salt = exchange hash H, label = session id
            crown::hazmat::kdf::sshkdf::derive(
                crown::envelope::EvpHash::new_sha256,
                &secret_bytes,
                salt_bytes,
                label.as_bytes(),
                typ,
                length,
            )?
        }
        crate::args::KdfAlgorithm::Pkcs12Kdf => crown::hazmat::kdf::pkcs12kdf::derive(
            crown::envelope::EvpHash::new_sha256,
            password_bytes,
            salt_bytes,
            id,
            iterations as u64,
            length,
        )?,
        crate::args::KdfAlgorithm::SrtpKdf => {
            // password = master key, salt = master salt, label = RFC 3711 label
            crown::hazmat::kdf::srtpkdf::derive_aes_cm(
                &secret_bytes,
                salt_bytes,
                &[],
                iterations,
                srtp_label,
            )?
        }
        crate::args::KdfAlgorithm::X963Kdf => crown::hazmat::kdf::sskdf::x963_derive_hash(
            crown::envelope::EvpHash::new_sha256,
            &secret_bytes,
            label.as_bytes(),
            length,
        )?,
        crate::args::KdfAlgorithm::X942Kdf => {
            use crown::hazmat::kdf::x942kdf::{derive, CekAlg};
            // password = Z (shared secret); label = empty; partyU/partyV from salt
            let cek = match id {
                1 => CekAlg::Aes128Wrap,
                2 => CekAlg::Aes192Wrap,
                3 => CekAlg::Aes256Wrap,
                _ => CekAlg::Des3Wrap,
            };
            derive(
                crown::envelope::EvpHash::new_sha256,
                password_bytes,
                cek,
                salt_bytes,
                b"",
                b"",
                b"",
                true,
                length,
            )?
        }
        crate::args::KdfAlgorithm::Krb5Kdf => {
            use crown::hazmat::block::aes::Aes;
            use crown::hazmat::kdf::krb5kdf::{derive, derive_des3};
            use crown::legacy::block::des::TripleDes;
            // secret = cipher key; salt = constant; id: 1=AES, 2=3DES
            match id {
                1 => {
                    let c = Aes::new(&secret_bytes)?;
                    derive(&c, length, salt_bytes)?
                }
                _ => {
                    let c = TripleDes::new(&secret_bytes)?;
                    derive_des3(&c, salt_bytes)?
                }
            }
        }
        crate::args::KdfAlgorithm::Kbkdf => {
            use crown::hazmat::kdf::kbkdf::{derive_hmac, FixedInput, Mode};
            let fi = FixedInput {
                label: label.as_bytes(),
                context: salt_bytes,
                iv: &[],
                use_l: true,
                use_separator: true,
                r: 32,
            };
            derive_hmac(
                crown::envelope::EvpHash::new_sha256_hmac,
                Mode::Counter,
                &secret_bytes,
                &fi,
                length,
            )?
        }
        crate::args::KdfAlgorithm::Ikev2Kdf => {
            use crown::hazmat::kdf::ikev2kdf::seedkey_gen;
            // password = DH secret; salt = Ni||Nr concatenated
            let mid = salt_bytes.len() / 2;
            let (ni, nr) = salt_bytes.split_at(mid);
            seedkey_gen(
                crown::envelope::EvpHash::new_sha256_hmac,
                password_bytes,
                ni,
                nr,
            )?
        }
    };

    let output = if hex {
        hex::encode(&derived_key)
    } else if base64 {
        crown::pki::asn1::pem::base64_encode(&derived_key)
    } else {
        String::from_utf8_lossy(&derived_key).to_string()
    };

    if let Some(out_file) = out_file {
        std::fs::write(out_file, output)?;
    } else {
        println!("{}", output);
    }

    Ok(())
}
