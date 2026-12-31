# Architecture

`crown` is a pure-Rust cryptographic library with optional hardware
acceleration. This page is the map of crate boundaries, feature layers, and
dispatch. Algorithm coverage is in [algorithms-status.md](algorithms-status.md);
adversaries and limits are in [threat-model.md](threat-model.md); assembly
provenance is in [asm-manifest.md](asm-manifest.md).

## Three-tier namespace

Cargo feature unification turns a feature on for the whole graph once any
dependent enables it. Broken algorithms are therefore not merely feature-gated:
they are also unreachable from the recommended paths.

| Tier | Path | Gate | What belongs here |
|---|---|---|---|
| Recommended | `crown::*` | always, or a functional feature (`asymmetric`, `pqc`, `pki`, …) | AEAD, modern hashes, HMAC/KMAC/CMAC, HKDF, passwords, Ed25519/X25519, ECDSA/ECDH, SM2, X448/Ed448, RSA, HPKE, ML-KEM/ML-DSA/SLH-DSA, X.509 and PKI |
| Hazardous | `crown::hazmat::*` | the same functional features as the underlying primitive | Raw block and stream ciphers, unauthenticated modes, one-time MACs, SHA-1, protocol KDFs, PBES2, finite-field DH |
| Legacy | `crown::legacy::*` | `legacy` (off by default) | MD2/MD4/MD5, RIPEMD-160, Whirlpool, MDC-2, DES and other obsolete ciphers, RC4, ECB/CFB/OFB, CBC-HMAC, PBKDF1, DSA |

Implementations of weak hashes live in a crate-private `hash::hidden` module
and are re-exported only from `crown::legacy::hash` or `crown::hazmat::hash`.
Enabling `legacy` anywhere in the graph cannot make `crown::hash` grow an
`Md5` type. Audit imports with `rg "crown::(hazmat|legacy)::"` or with Clippy
`disallowed-types` / `disallowed-methods`.

## `no_std`, `alloc`, and `std`

The crate is `no_std` unless `std` is on. Only 32-bit and 64-bit targets
compile.

| Feature | Layer | What it adds |
|---|---|---|
| *(none)* | `core` | Stack-only symmetric AEAD, hashes, HMAC, and the `Copy` error type |
| `alloc` | `alloc` | `envelope` type erasure, DRBG, KMAC, RSA, Ed448, HPKE, PQC, PKI, heap KDFs |
| `std` | `std` | Implies `alloc` and `getrandom`: `OsRng`, OS-seeded DRBGs, `std::io` adapters |
| `platform-cert` | OS | Implies `std` + `pki`. See below |
| `default` | `std` + `asm` | Fast symmetric, hash, AEAD, MAC, HKDF, and RNG core |
| `full` | modern suite | `std`, `password`, `marshal`, `asymmetric`, `pqc`, `pki`, `asm` |
| `pki` | PKI codecs | Implies `alloc` + `asymmetric`. Does **not** enable `pqc`; ML-DSA and SLH-DSA certificates need `pqc` as well |


`CryptoError` is `Copy`, `Eq`, and `core::error::Error` in every feature
set. Payloads are `'static` strings, integers, or `core::str::Utf8Error`.
`Display` formats onto the stack; failure paths do not allocate.

`SharedSecret<N>` is a transparent `[u8; N]` with redacted `Debug`,
constant-time equality, and `zeroize` on drop. High-level `Evp*` envelopes
are `Send + Sync`.

## PKI boundary

`x509` and `pki` (`asn1`, `pkcs7`, `pkcs12`, `cms`, `ocsp`, `cmp`, `crmf`,
`ts`) are codecs and pure validators. They do not open sockets. Callers that
need revocation or AIA fetch URLs from `Certificate::ocsp_urls`,
`ca_issuer_urls`, `crl_urls`, and `freshest_crl_urls`, then pass bytes back
in. CMP is a message and protection layer, not a transaction state machine.
CMS `CompressedData` is absent (no compression backend).

`platform-cert` is opt-in (`x509::Store::system`, modeled on Go
`SystemCertPool`):

- Linux, Android, BSD, Solaris: load PEM anchors from `SSL_CERT_FILE`,
  `SSL_CERT_DIR`, or the usual system bundle into the pure-Rust verifier.
- macOS, iOS, and Windows: `Store::is_system_pool` delegates to
  `Security.framework` or `crypt32.dll` unless those environment variables
  override the roots. Extra anchors added to that store, and chains the OS
  rejects, fall through to the pure-Rust RFC 5280 checks (including custom
  and PQC roots (ML-DSA / SLH-DSA roots also need the `pqc` feature).

## Hardware dispatch

`crown/build.rs` emits cfgs only. It does not compile C.

```mermaid
flowchart TD
  req["feature asm?"] -->|no| rust["pure-Rust constant-time"]
  req -->|yes| elf{"ELF and arch?"}
  elf -->|"x86_64 Linux, Android, BSD"| t1x["crown_x86_64_asm"]
  elf -->|"aarch64 Linux, Android"| t1a["crown_aarch64_asm"]
  elf -->|"other x86_64 or aarch64"| simd["core::arch intrinsics if the CPU has them"]
  simd -->|miss| rust
  t1x --> probe["runtime probe, else Rust"]
  t1a --> probe
  exp["asm-experimental"] --> t2["bn, nistz256, ed25519/x25519, ML-DSA NTT, SM3/SM4, AVX-512 XTS, riscv64"]
```

**Tier 1 (`asm`, default).** Flat-buffer symmetric, hash, MAC, and AEAD
kernels:

- ELF `x86_64` (Linux, Android, FreeBSD, NetBSD, OpenBSD, Dragonfly): System
  V assembly, `crown_x86_64_asm`. Windows and macOS do not set this cfg
  (COFF / Mach-O, different ABI).
- ELF `aarch64` (Linux, Android): AAPCS64 assembly, `crown_aarch64_asm`.
- Every other `x86_64` or `aarch64` target with `asm`: `core::arch`
  intrinsics, selected at runtime when `std` is on and at compile time from
  `target_feature` otherwise.

Non-ELF intrinsics, all little-endian:

- AES-NI / ARMv8 AES. ECB, CBC, and 128-bit CTR pipeline 4 blocks. AES-GCM
  CTR-32 keeps round keys in vector registers and encrypts 8 blocks, then 4.
- GHASH via PCLMULQDQ (plus SSSE3/SSE2) or PMULL. Full 64-byte groups use one
  delayed reduction over `H^4`, `H^3`, `H^2`, and `H`.
- SHA-256 NI (`sha` on `x86_64`, `sha2` on AArch64).
- Non-ELF AArch64 SHA-512 and SHA-3 when the CPU advertises `sha3`. SHA-512
  uses `vsha512*`. SHA-3 is Keccak-f[1600] with EOR3/RAX1/XAR/BCAX and one
  lane duplicated in a `uint64x2_t`. Apple Silicon is the tested case. ELF
  AArch64 keeps the perlasm Keccak and SHA-512 modules.
- Non-ELF `x86_64` has no SHA-512 NI. SSSE3 or AVX2 only byte-swaps and
  extends the message schedule; the 80 compression rounds stay scalar.
- ChaCha20, Poly1305, and the ML-KEM NTT (AVX2 or NEON).

**Tier 2 (`asm-experimental`, implies `asm`).** Variable-limb and less-audited
bodies: Montgomery/RSAZ `bn`, P-256 `nistz256`, `ed25519`/`x25519`, ML-DSA
AVX2 NTT, SM3, SM4, VAES/AVX-512 XTS, and all `riscv64` assembly
(`crown_riscv64_asm`, Linux/Android only). CPUs without the required
extension stay on the Rust implementation. There is no T-table AES assembly;
SSSE3 `vpaes` or bitsliced `aes_ct` is the software AES.

Runtime probes:

| ISA | Mechanism |
|---|---|
| ELF `x86_64` | `CPUID` into `crown_asm_OPENSSL_ia32cap_P` (`.init_array`) |
| other `x86_64` | `std::arch::is_x86_feature_detected` |
| ELF `aarch64` | `getauxval` `AT_HWCAP` / `AT_HWCAP2`, plus `MIDR_EL1` when `HWCAP_CPUID` is set. No `OPENSSL_armcap` environment override |
| other `aarch64` | `std::arch::is_aarch64_feature_detected` |
| `riscv64` | `riscv_hwprobe` `IMA_EXT_0`, `AT_HWCAP` for `V`, and an optional `OPENSSL_riscvcap` override because older qemu-user omits the multi-letter bits |

`default-features = false` compiles with none of the above. WASM and other
architectures are pure Rust.

## Companion crates

| Crate | Role |
|---|---|
| [`crown-rustls`](../crown-rustls) | `rustls` 0.23 `CryptoProvider`. TLS 1.3 plus `tls12`. Default key exchange starts at `X25519MLKEM768`. `SECP521R1` is on `ALL_KX_GROUPS`, not on `DEFAULT_KX_GROUPS`. Verifiers are `crown::x509`. HPKE covers P-256/384/521 and X25519 |
| [`crown-cabi`](../crown-cabi) | C static library (`crate-type = ["staticlib"]`, link name `crown`). `cbindgen` header. Default feature `asm`; optional `platform-cert`. The Rust dependency enables `full`, `legacy`, and `unstable` |
| [`crown-wasm`](../crown-wasm) | `wasm-bindgen` `cdylib` for the playground. `std`, `password`, `pqc`, `pki`, and `legacy`; `asm` is off |
| [`crown-bin`](../crown-bin) | `crown` CLI (hash, AEAD, KDF, X.509, PKCS#7, PKCS#12, OCSP, …). Depends on `full` and `legacy` |
| [`ssh/`](../ssh) | Out-of-workspace CMake project. libssh2 `libssh2-1.11.1` with a crown-cabi crypto backend (`crown-ssh`) |

Workspace version is `0.35.0`. MSRV is Rust `1.95`.
