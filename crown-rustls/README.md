# crown-rustls

`rustls` 0.23 `CryptoProvider` and `crown::x509`-backed certificate verifiers built on `crown`.

- `no_std + alloc` compatible (`default-features = false`)
- Post-quantum hybrid key exchange enabled by default (`X25519MLKEM768`)
- Vetted hardware acceleration (`asm`) enabled by default

## Features

- `default = ["std", "tls12", "asm"]`
- `std`: enables `std` support in `crown`, `rustls`, and `rustls-pki-types`
- `alloc`: explicit `alloc` feature flag (works with `--no-default-features`)
- `tls12`: enables TLS 1.2 cipher suites (`ECDHE-ECDSA` and `ECDHE-RSA`)
- `logging`: enables `rustls/logging`
- `platform-cert`: enables opt-in OS certificate verification and system root store loading (`CrownServerCertVerifier::system` / `CrownServerCertVerifier::system_with_extra_roots`, backed by `crown/platform-cert`)
- `asm`: enables vetted `crown/asm` hardware acceleration (enabled by default)
- `asm-experimental`: enables opt-in `crown/asm-experimental` assembly backends (P-256 `nistz256`, `ed25519`/`x25519`, Montgomery/RSAZ `bn`, ML-DSA NTT, `riscv64`)

## Supported Cryptography

- **TLS 1.3 cipher suites** (with QUIC packet & header protection):
  - `TLS13_AES_256_GCM_SHA384`
  - `TLS13_AES_128_GCM_SHA256`
  - `TLS13_CHACHA20_POLY1305_SHA256`
- **TLS 1.2 cipher suites** *(feature `tls12`)*:
  - `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`
  - `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`
  - `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`
  - `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
  - `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
  - `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
- **Key exchange groups**:
  - Post-quantum hybrids: `X25519MLKEM768` (default first), `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`
  - Classical ECDHE: `X25519`, `SECP256R1`, `SECP384R1`
  - Standalone ML-KEM: `MLKEM768`, `MLKEM1024`
- **Authentication & verification**:
  - Ed25519, ECDSA (P-256 / P-384 / P-521), RSA (PSS & PKCS#1 v1.5, 2048–8192 bits), and ML-DSA (44 / 65 / 87)
  - Private key formats: PKCS#8, SEC1, PKCS#1
- **HPKE / ECH (`hpke`)**:
  - RFC 9180 Base-mode `rustls::crypto::hpke::Hpke` implementation backed by `crown::hpke`
  - `hpke::ALL_SUPPORTED_SUITES`: DHKEM(P-256 / P-384 / P-521 / X25519) with AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305
- **Session resumption tickets (`Ticketer`)** *(feature `std`)*:
  - `Ticketer::new()` backed by `crown` ChaCha20-Poly1305 AEAD and `rustls::ticketer::TicketRotator` (12-hour lifetime, 6-hour key rotation)
- **Certificate verifiers**:
  - `CrownServerCertVerifier`: RFC 5280 chain validation (`Purpose::SslServer`) + strict RFC 6125 / WebPKI DNS & IP SAN verification (no CN fallback) + CRL revocation checking + RFC 6960 OCSP stapling verification (direct issuer and delegated `id-kp-OCSPSigning` responders)
  - `CrownClientCertVerifier`: required or optional (`allow_unauthenticated`) mutual TLS client verification (`Purpose::SslClient`)

## Quick Start

```rust,no_run
use std::sync::Arc;
use crown::x509::Store;
use crown_rustls::{CrownServerCertVerifier, default_provider};
use rustls::ClientConfig;

let store = Store::new(); // or `Store::system()?` / `CrownServerCertVerifier::system()?` with feature `platform-cert`
let verifier = Arc::new(CrownServerCertVerifier::new(store));

let _client_config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_no_client_auth();
```
