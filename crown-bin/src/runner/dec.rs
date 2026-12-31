use crate::args::{ArgsDec, Cipher};
use crate::utils::pki::write_secret_file;

pub fn run_dec(args: ArgsDec) -> anyhow::Result<()> {
    let ArgsDec {
        algorithm,
        key,
        iv,
        aad_file,
        in_file,
        out_file,
        tagin,
        rounds,
        padding_mode,
    } = args;
    let mut infile = zeroize::Zeroizing::new(std::fs::read(in_file)?);
    let key = zeroize::Zeroizing::new(hex::decode(key)?);
    let iv = hex::decode(iv)?;
    let aad = match aad_file {
        Some(aad_file) => std::fs::read(aad_file)?,
        None => vec![],
    };

    let cipher = algorithm.to_cipher(&key, &iv, rounds)?;

    match cipher {
        Cipher::Aead(cipher) => {
            match tagin {
                Some(tagfile) => {
                    let tag = std::fs::read(tagfile)?;
                    cipher.open_in_place_separate_tag(&mut infile, &tag, &iv, &aad)?;
                }
                None => {
                    cipher.open_in_place(&mut infile, &iv, &aad)?;
                }
            }
            write_secret_file(&out_file, &infile)?;
        }
        Cipher::Stream(mut cipher) => {
            cipher.decrypt(&mut infile)?;
            write_secret_file(&out_file, &infile)?;
        }
        Cipher::Block(mut cipher) => {
            cipher.set_padding(padding_mode.into());
            cipher.decrypt_alloc(&mut infile)?;
            write_secret_file(&out_file, &infile)?;
        }
        Cipher::Xts(cipher) => {
            cipher.decrypt(&iv, &mut infile)?;
            write_secret_file(&out_file, &infile)?;
        }
    }

    Ok(())
}
