use std::io::Write;

use crate::{args::ArgsRand, size_parser::parse_size, utils::pki};

pub fn run_rand(args_hash: ArgsRand) -> anyhow::Result<()> {
    let ArgsRand {
        hex,
        base64,
        out,
        size,
    } = args_hash;
    let size = parse_size(&size)?;

    let mut buf = zeroize::Zeroizing::new(vec![0u8; size]);
    crown::rng::fill_os_random(buf.as_mut_slice())?;
    let encoded = if hex {
        hex::encode(buf.as_slice()).into_bytes()
    } else if base64 {
        crown::pki::asn1::pem::base64_encode(buf.as_slice()).into_bytes()
    } else {
        buf.to_vec()
    };

    if let Some(path) = out {
        if !hex && !base64 {
            #[cfg(unix)]
            {
                let mut file = crate::utils::write_file(&path, size)?;
                file.as_mut().copy_from_slice(&encoded);
                return Ok(());
            }
        }
        pki::write_secret_file(&path, &encoded)?;
    } else {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&encoded)?;
        if hex || base64 {
            stdout.write_all(b"\n")?;
        }
    }

    Ok(())
}
