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

    let password_bytes = zeroize::Zeroizing::new(password.into_bytes());
    let salt_bytes = salt.as_bytes();
    let secret_bytes = zeroize::Zeroizing::new(match &secret {
        Some(s) => hex::decode(s)?,
        None => password_bytes.to_vec(),
    });

    let derived_key = match algorithm {
        crate::args::KdfAlgorithm::Pbkdf2 => crown::password::pbkdf2::key(
            &password_bytes,
            salt_bytes,
            iterations,
            length,
            crown::hash::sha256::new256,
        ),
        crate::args::KdfAlgorithm::Scrypt => crown::password::scrypt::key(
            &password_bytes,
            salt_bytes,
            scrypt_n(iterations)?,
            8,
            1,
            length,
        )?,
        crate::args::KdfAlgorithm::Argon2 => crown::password::argon2::id_key(
            &password_bytes,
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
                &password_bytes,
                salt_bytes,
                &[],
                &mut output,
            )?;
            output
        }
        crate::args::KdfAlgorithm::Bcrypt => {
            let cost = bcrypt_cost(iterations)?;
            crown::password::bcrypt::generate_from_password(&password_bytes, cost)?
        }
        crate::args::KdfAlgorithm::Pbkdf1 => crown::legacy::kdf::pbkdf1::derive(
            crown::envelope::EvpHash::new_sha256,
            &password_bytes,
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
            &password_bytes,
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
                &password_bytes,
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
                &password_bytes,
                ni,
                nr,
            )?
        }
    };

    let derived_key = zeroize::Zeroizing::new(derived_key);
    let output = encode_kdf_output(&derived_key, hex, base64);

    if let Some(out_file) = out_file {
        crate::utils::pki::write_secret_file(&out_file, &output)?;
    } else {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&output)?;
        if hex || base64 {
            stdout.write_all(b"\n")?;
        }
    }

    Ok(())
}

/// `--iterations` is a power-of-two scrypt `N`, or `log2(N)` when it is not.
fn scrypt_n(iterations: u32) -> anyhow::Result<usize> {
    if iterations > 1 && iterations.is_power_of_two() {
        return Ok(iterations as usize);
    }
    if (1..32).contains(&iterations) {
        return Ok(1usize << iterations);
    }
    anyhow::bail!("scrypt --iterations must be a power-of-two N (> 1) or log2(N) in 1..=31")
}

fn bcrypt_cost(iterations: u32) -> anyhow::Result<u32> {
    if !(4..=31).contains(&iterations) {
        anyhow::bail!("bcrypt cost (--iterations) must be in 4..=31");
    }
    Ok(iterations)
}

fn encode_kdf_output(derived_key: &[u8], hex_out: bool, base64_out: bool) -> Vec<u8> {
    if hex_out {
        hex::encode(derived_key).into_bytes()
    } else if base64_out {
        crown::pki::asn1::pem::base64_encode(derived_key).into_bytes()
    } else {
        derived_key.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrypt_iterations_are_n_or_log2_n() {
        assert_eq!(scrypt_n(4096).unwrap(), 4096);
        assert_eq!(scrypt_n(14).unwrap(), 1 << 14);
        assert_eq!(scrypt_n(4).unwrap(), 4);
        assert!(scrypt_n(0).is_err());
        assert!(scrypt_n(3).is_ok());
        assert!(scrypt_n(100).is_err());
    }

    #[test]
    fn bcrypt_cost_is_not_log2() {
        assert_eq!(bcrypt_cost(12).unwrap(), 12);
        assert!(bcrypt_cost(4096).is_err());
        assert!(bcrypt_cost(3).is_err());
        let hash =
            crown::password::bcrypt::generate_from_password(b"secret", bcrypt_cost(4).unwrap())
                .unwrap();
        assert_eq!(crown::password::bcrypt::cost(&hash).unwrap(), 4);
    }

    #[test]
    fn raw_kdf_output_preserves_non_utf8_bytes() {
        assert_eq!(
            encode_kdf_output(&[0xff, 0x00, 0xfe], false, false),
            vec![0xff, 0x00, 0xfe]
        );
        assert_eq!(encode_kdf_output(&[0xff], true, false), b"ff");
    }
}
