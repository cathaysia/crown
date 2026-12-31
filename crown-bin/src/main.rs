mod size_parser;
mod utils;

mod runner;

use crate::runner::hash::calc_and_output_hash;
use clap::Parser;
use tracing::*;
use utils::init_logger;

mod args;

const BIN_NAME: &str = "crown";

fn main() -> anyhow::Result<()> {
    init_logger();

    let prog = std::env::args().next();
    let prog = {
        prog.and_then(|prog| {
            let path = std::path::Path::new(&prog);
            path.file_stem().map(|v| v.to_string_lossy().to_string())
        })
        .unwrap_or("md5sum".into())
        .to_lowercase()
    };
    if prog != BIN_NAME {
        return main_mock(&prog);
    }

    let args = args::Args::parse();
    trace_redacted_args();
    match args {
        args::Args::Hash(args_hash) => runner::run_hash(args_hash)?,
        args::Args::Rand(args_rand) => runner::rand::run_rand(args_rand)?,
        args::Args::Enc(args) => runner::run_enc(args)?,
        args::Args::Dec(args) => runner::run_dec(args)?,
        args::Args::Kdf(args) => runner::run_kdf(args)?,
        args::Args::Wrap(args) => runner::run_wrap(args)?,
        args::Args::Ff1(args) => runner::run_ff1(args)?,
        args::Args::Mac(args) => runner::run_mac(args)?,
        args::Args::Otp(args) => runner::run_otp(args)?,
        args::Args::Sign(args) => runner::run_sign(args)?,
        args::Args::Kem(args) => runner::run_kem(args)?,
        args::Args::X509(args) => runner::run_x509(args)?,
        args::Args::Pkcs7(args) => runner::run_pkcs7(args)?,
        args::Args::Pkcs12(args) => runner::run_pkcs12(args)?,
        args::Args::Pkey(args) => runner::run_pkey(args)?,
        args::Args::Ocsp(args) => runner::run_ocsp(args)?,
        args::Args::Ts(args) => runner::run_ts(args)?,
        args::Args::Cmp(args) => runner::run_cmp(args)?,
        args::Args::Crmf(args) => runner::run_crmf(args)?,
    }

    Ok(())
}

fn main_mock(prog: &str) -> anyhow::Result<()> {
    debug!("mock as {prog}");
    let arg = args::Md5::parse();
    calc_and_output_hash(prog.parse()?, arg.files, false, None, None)
}

fn trace_redacted_args() {
    const SENSITIVE: &[&str] = &[
        "--key",
        "--password",
        "--secret",
        "--ca-password",
        "--key-password",
    ];
    let mut redacted = Vec::new();
    let mut redact_next = false;
    for arg in std::env::args().skip(1) {
        if redact_next {
            redacted.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if let Some((name, _)) = arg.split_once('=') {
            if SENSITIVE.contains(&name) {
                redacted.push(format!("{name}=[REDACTED]"));
                continue;
            }
        }
        if SENSITIVE.contains(&arg.as_str()) {
            redacted.push(arg);
            redact_next = true;
            continue;
        }
        redacted.push(arg);
    }
    trace!(argv = ?redacted);
}
