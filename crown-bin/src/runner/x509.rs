use std::time::{SystemTime, UNIX_EPOCH};

use crate::args::{ArgsX509, X509Op};
use crate::utils::pki::{self, FileRng};
use crown::pki::asn1::time::Asn1Time;
use crown::x509::extensions::{crl_number, CrlReason};
use crown::x509::{
    CertificateBuilder, CertificateList, RevokedCertificate, Store, VerifyFlags, VerifyOptions,
};

pub fn run_x509(args: ArgsX509) -> anyhow::Result<()> {
    match args.op {
        X509Op::Info { input } => {
            let certificate = pki::load_certificate(&input)?;
            print!("{}", pki::certificate_report(&certificate));
        }
        X509Op::Fingerprint { input, hash } => {
            let certificate = pki::load_certificate(&input)?;
            let hash = pki::hash_from_cli(hash)?;
            let digest = certificate.fingerprint(hash)?;
            println!(
                "{} Fingerprint={}",
                pki::hash_name(hash).to_uppercase(),
                pki::colon_hex(&digest)
            );
        }
        X509Op::Verify {
            input,
            issuer,
            trust,
            untrusted,
            crls,
            crl_check,
            crl_check_all,
            policy_check,
            explicit_policy,
            x509_strict,
            partial_chain,
            purpose,
            no_check_time,
            dns_name,
            sm2_id,
        } => {
            let certificate = pki::load_certificate(&input)?;
            let now = if no_check_time {
                None
            } else {
                Some(unix_time())
            };
            if trust.is_empty() {
                let issuer = issuer
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("--issuer or --trust is required"))?;
                let issuer = pki::load_certificate(issuer)?;
                match &sm2_id {
                    Some(id) => certificate.verify_with_sm2_id(&issuer, now, id.as_bytes())?,
                    None => certificate.verify(&issuer, now)?,
                }
                if let Some(name) = &dns_name {
                    ensure_dns_name(&certificate, name)?;
                }
                println!("OK");
                return Ok(());
            }
            let mut store = Store::new();
            for path in &trust {
                for anchor in pki::load_certificates(path)? {
                    store.add_trusted_certificate(anchor);
                }
            }
            for path in &crls {
                store.add_crl(pki::load_crl(path)?);
            }
            let mut options = VerifyOptions {
                time: now,
                purpose: pki::purpose_from_cli(purpose),
                flags: VerifyFlags {
                    crl_check,
                    crl_check_all,
                    policy_check,
                    explicit_policy,
                    inhibit_any_policy: false,
                    inhibit_map: false,
                    x509_strict,
                    partial_chain,
                },
                dns_name,
                ..Default::default()
            };
            for path in &untrusted {
                options.untrusted.extend(pki::load_certificates(path)?);
            }
            match crown::x509::verify_certificate(&store, &certificate, &options) {
                Ok(result) => {
                    println!("OK (chain length {})", result.chain().len());
                    for (index, element) in result.chain().iter().enumerate() {
                        let role = if index == 0 {
                            "leaf"
                        } else if index + 1 == result.chain().len() {
                            "anchor"
                        } else {
                            "intermediate"
                        };
                        println!("  {role}: {}", element.subject());
                    }
                }
                Err(error) => {
                    println!("FAILURE: {} (code {})", error, error.code());
                    std::process::exit(1);
                }
            }
        }
        X509Op::SelfSign {
            key,
            key_password,
            subject,
            days,
            serial,
            sans,
            ca,
            hash,
            der,
            out,
        } => {
            let info = pki::load_private_key_info(&key, Some(&key_password))?;
            let private_key = info.decode()?;
            let name = pki::parse_name(&subject)?;
            let hash = pki::hash_from_cli(hash)?;
            let algorithm = pki::signature_algorithm_for_key(&private_key, hash)?;
            let (not_before, not_after) = validity_window(days)?;
            let mut builder = CertificateBuilder::new(
                name.clone(),
                crown::x509::SubjectPublicKeyInfo::from_public_key(&private_key.public_key()?)?,
                algorithm,
            );
            builder.issuer = name;
            builder.not_before = not_before;
            builder.not_after = not_after;
            builder.serial_number = pki::resolve_serial(serial.as_deref())?;
            builder.extensions =
                pki::issuance_extensions(&builder.subject, &private_key.public_key()?, &sans, ca)?;
            let certificate = builder.sign(&private_key, &mut FileRng)?;
            let output = if der {
                certificate.encode()
            } else {
                certificate.to_pem().into_bytes()
            };
            pki::write_output(out.as_deref(), &output)?;
        }
        X509Op::Issue {
            csr,
            ca,
            ca_key,
            ca_password,
            days,
            serial,
            sans,
            is_ca,
            hash,
            der,
            out,
        } => {
            let request = pki::load_csr(&csr)?;
            request.verify_signature()?;
            let ca_certificate = pki::load_certificate(&ca)?;
            let ca_info = pki::load_private_key_info(&ca_key, Some(&ca_password))?;
            let ca_private = ca_info.decode()?;
            let hash = pki::hash_from_cli(hash)?;
            let algorithm = pki::signature_algorithm_for_key(&ca_private, hash)?;
            let (not_before, not_after) = validity_window(days)?;
            let mut builder = CertificateBuilder::from_request(&request, algorithm);
            builder.issuer = ca_certificate.subject().clone();
            builder.not_before = not_before;
            builder.not_after = not_after;
            builder.serial_number = pki::resolve_serial(serial.as_deref())?;
            let public_key = request.info().subject_public_key_info.public_key.clone();
            builder.extensions =
                pki::issuance_extensions(&builder.subject, &public_key, &sans, is_ca)?;
            let certificate = builder.sign(&ca_private, &mut FileRng)?;
            let output = if der {
                certificate.encode()
            } else {
                certificate.to_pem().into_bytes()
            };
            pki::write_output(out.as_deref(), &output)?;
        }
        X509Op::Crl {
            ca,
            ca_key,
            ca_password,
            revoke,
            days,
            crl_number: number,
            hash,
            out,
        } => {
            let ca_certificate = pki::load_certificate(&ca)?;
            let ca_info = pki::load_private_key_info(&ca_key, Some(&ca_password))?;
            let ca_private = ca_info.decode()?;
            let hash = pki::hash_from_cli(hash)?;
            let algorithm = pki::signature_algorithm_for_key(&ca_private, hash)?;
            let (this_update, next_update) = validity_window(days)?;
            let mut entries = Vec::new();
            for item in &revoke {
                let (serial, reason) = match item.split_once(':') {
                    Some((serial, reason)) => (serial, Some(reason)),
                    None => (item.as_str(), None),
                };
                let serial = hex::decode(serial)?;
                let mut entry = RevokedCertificate::new(serial, this_update);
                if let Some(reason) = reason {
                    entry = entry.reason(parse_reason(reason)?);
                }
                entries.push(entry);
            }
            let mut extensions = Vec::new();
            if let Some(number) = number {
                extensions.push(crl_number(&number.to_be_bytes()));
            }
            let crl = CertificateList::build(
                ca_certificate.subject().clone(),
                this_update,
                Some(next_update),
                entries,
                extensions,
                algorithm,
                &ca_private,
                &mut FileRng,
            )?;
            pki::write_output(out.as_deref(), crl.to_pem().as_bytes())?;
        }
        X509Op::CsrInfo { input } => {
            let csr = pki::load_csr(&input)?;
            print!("{}", pki::csr_report(&csr));
        }
        X509Op::CsrVerify { input, sm2_id } => {
            let csr = pki::load_csr(&input)?;
            let result = match &sm2_id {
                Some(id) => csr.verify_signature_with_sm2_id(id.as_bytes()),
                None => csr.verify_signature(),
            };
            report_verify(result)?;
        }
        X509Op::AcInfo { input } => {
            let certificate = pki::load_attribute_certificate(&input)?;
            print!("{}", pki::attribute_certificate_report(&certificate));
        }
        X509Op::AcVerify {
            input,
            issuer,
            no_check_time,
        } => {
            let certificate = pki::load_attribute_certificate(&input)?;
            let issuer = pki::load_certificate(&issuer)?;
            let now = if no_check_time {
                None
            } else {
                Some(unix_time())
            };
            certificate.verify(&issuer, now)?;
            println!("OK");
        }
        X509Op::CrlInfo { input } => {
            let crl = pki::load_crl(&input)?;
            print!("{}", pki::crl_report(&crl));
        }
        X509Op::CrlVerify {
            input,
            issuer,
            sm2_id,
        } => {
            let crl = pki::load_crl(&input)?;
            let issuer = pki::load_certificate(&issuer)?;
            let result = match &sm2_id {
                Some(id) => crl.verify_signature_with_sm2_id(issuer.public_key(), id.as_bytes()),
                None => crl.verify_signature(issuer.public_key()),
            };
            report_verify(result)?;
        }
        X509Op::CrlCheck {
            input,
            issuer,
            serial,
            sm2_id,
        } => {
            let crl = pki::load_crl(&input)?;
            let issuer = pki::load_certificate(&issuer)?;
            let result = match &sm2_id {
                Some(id) => crl.verify_signature_with_sm2_id(issuer.public_key(), id.as_bytes()),
                None => crl.verify_signature(issuer.public_key()),
            };
            match result {
                Ok(()) => {}
                Err(crown::error::CryptoError::AuthenticationFailed) => {
                    anyhow::bail!("CRL signature verification failed");
                }
                Err(error) => return Err(error.into()),
            }
            let serial = hex::decode(&serial)?;
            match crl.is_revoked(&serial) {
                Some(revoked) => {
                    println!("REVOKED ({})", pki::format_time(revoked.revocation_date));
                    std::process::exit(1);
                }
                None => println!("NOT REVOKED"),
            }
        }
    }
    Ok(())
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn validity_window(days: u64) -> anyhow::Result<(Asn1Time, Asn1Time)> {
    let now = unix_time();
    let not_before_unix = now
        .checked_sub(60)
        .ok_or_else(|| anyhow::anyhow!("validity window underflow"))?;
    let span = days
        .checked_mul(86_400)
        .and_then(|seconds| i64::try_from(seconds).ok())
        .ok_or_else(|| anyhow::anyhow!("validity window overflow"))?;
    let not_after_unix = now
        .checked_add(span)
        .ok_or_else(|| anyhow::anyhow!("validity window overflow"))?;
    Ok((
        Asn1Time::from_unix(not_before_unix, use_utc_time(not_before_unix)),
        Asn1Time::from_unix(not_after_unix, use_utc_time(not_after_unix)),
    ))
}

/// RFC 5280 §4.1.2.5: UTCTime for 1950–2049, GeneralizedTime otherwise.
fn use_utc_time(unix: i64) -> bool {
    (-631_152_000..2_524_608_000).contains(&unix)
}

fn ensure_dns_name(certificate: &crown::x509::Certificate, name: &str) -> anyhow::Result<()> {
    if certificate.check_host_strict(name) || certificate.check_ip_asc(name) {
        Ok(())
    } else {
        anyhow::bail!("hostname mismatch")
    }
}

fn parse_reason(text: &str) -> anyhow::Result<CrlReason> {
    Ok(match text.to_ascii_lowercase().as_str() {
        "unspecified" => CrlReason::Unspecified,
        "keycompromise" => CrlReason::KeyCompromise,
        "cacompromise" => CrlReason::CaCompromise,
        "affiliationchanged" => CrlReason::AffiliationChanged,
        "superseded" => CrlReason::Superseded,
        "cessationofoperation" => CrlReason::CessationOfOperation,
        "certificatehold" => CrlReason::CertificateHold,
        "removefromcrl" => CrlReason::RemoveFromCrl,
        "privilegewithdrawn" => CrlReason::PrivilegeWithdrawn,
        "aacompromise" => CrlReason::AaCompromise,
        other => anyhow::bail!("unknown CRL reason {other:?}"),
    })
}

fn report_verify(result: crown::error::CryptoResult<()>) -> anyhow::Result<()> {
    match result {
        Ok(()) => {
            println!("OK");
            Ok(())
        }
        Err(crown::error::CryptoError::AuthenticationFailed) => {
            println!("FAILURE");
            std::process::exit(1);
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_window_uses_utc_time_before_2050_and_rejects_overflow() {
        let (not_before, not_after) = validity_window(1).unwrap();
        assert!(not_before.utc);
        assert!(not_after.utc);
        assert!(not_before.year < 2050);
        assert!(not_after.year < 2050);

        let now = unix_time();
        let days_past_2050 = ((2_524_608_000 - now) / 86_400) as u64 + 2;
        let (_, not_after) = validity_window(days_past_2050).unwrap();
        assert!(!not_after.utc);
        assert!(not_after.year >= 2050);

        assert!(validity_window(u64::MAX).is_err());
    }
}
