# crown

![Crates.io Version](<https://img.shields.io/crates/v/crown?label=crown(crates.io)>)
![Crates.io Version](<https://img.shields.io/crates/v/crown-bin?label=crown-bin(crates.io)>)
[![check-unittest](https://github.com/cathaysia/crown/actions/workflows/check-unittest.yaml/badge.svg)](https://github.com/cathaysia/crown/actions/workflows/check-unittest.yaml)
[![publish-release](https://github.com/cathaysia/crown/actions/workflows/publish-release.yaml/badge.svg)](https://github.com/cathaysia/crown/actions/workflows/publish-release.yaml)
[![check-unittest-cross](https://github.com/cathaysia/crown/actions/workflows/check-unittest-cross.yaml/badge.svg)](https://github.com/cathaysia/crown/actions/workflows/check-unittest-cross.yaml)
[![check-benchmark](https://github.com/cathaysia/crown/actions/workflows/check-benchmark.yaml/badge.svg)](https://github.com/cathaysia/crown/actions/workflows/check-benchmark.yaml)

> 📚 **Documentation**: <https://docs.rs/crown/latest/crown/> · 🎮 **Playground**: <https://cathaysia.github.io/crown/>

> [!IMPORTANT]
> ALL ALGORITHMS ARE IMPLEMENTED FOLLOWING STANDARD SPECIFICATIONS, BUT THE LIBRARY HAS NOT UNDERGONE A FORMAL SECURITY AUDIT.
>
> THE SOFTWARE IS PROVIDED AS-IS, WITHOUT ANY GUARANTEES OR WARRANTIES.
>
> THE AUTHORS ASSUME NO RESPONSIBILITY OR LIABILITY FOR ANY DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES RESULTING FROM THE USE OF THIS SOFTWARE.

## Documentation

Full API reference is available at **<https://docs.rs/crown/latest/crown/>**.

## Playground

Try Crown online without installation — encrypt, decrypt, hash and more in your browser:

**<https://cathaysia.github.io/crown/>**

## Features

* **API-first design**: clean and intuitive, minimal boilerplate
* **First-class documentation**: comprehensive guides, examples, and references to get you started quickly — see [docs.rs](https://docs.rs/crown/latest/crown/)
* **`no_std` support**: works in embedded and bare-metal environments
* **Modern cryptographic primitives**: symmetric/asymmetric encryption, hashing, AEAD, post-quantum cryptography, and PKI

## Feature Flags

`default = ["std", "password", "marshal", "asymmetric", "pqc", "pki"]`

| Feature | Default | Implies | Description |
|---|---|---|---|
| `std` | Yes | `alloc`, `getrandom` | Standard library support and OS CSPRNG |
| `alloc` | via `std` | — | Heap-allocated APIs (`envelope`, `aead::gcm`, `aead::gcm_siv`, `aead::siv`, `drbg`, etc.) |
| `getrandom` | via `std` | — | OS CSPRNG (`crown::rng::{OsRng, fill_os_random}` and OS-seeded DRBGs) |
| `rand-core` | No | — | `rand_core` 0.9 trait interoperability (`RandCoreAdapter` and RNG/DRBG traits) |
| `password` | Yes | `alloc` | Password hashing schemes (Argon2, scrypt, bcrypt, PBKDF2, PBES2) |
| `marshal` | Yes | — | Hash state serialization and deserialization (`Marshalable`) |
| `asymmetric` | Yes | — | Classical asymmetric cryptography (BN, RSA, EC/ECDH/ECDSA, Ed25519/Ed448, X25519/X448, SM2, DH) |
| `pqc` | Yes | `alloc` | Post-quantum cryptography (ML-KEM, ML-DSA, SLH-DSA) |
| `pki` | Yes | `alloc`, `asymmetric`, `pqc` | ASN.1, X.509, PKCS#7, PKCS#12, CMS, OCSP, CMP, CRMF, RFC 3161 TS |
| `asm` | No | — | Optional assembly acceleration on supported ELF/SysV platforms (see matrix below) |
| `legacy` | No | — | Legacy and cryptographically broken algorithms (MD2/MD4/MD5/Whirlpool/MDC-2, DES/3DES/DESX/Blowfish/RC2/RC4/…, ECB/CFB/OFB, CBC-HMAC, PBKDF1, DSA) |

### Minimal `no_std` symmetric-only usage

Disable default features to pull in only the symmetric primitives and hashes without `std`, asymmetric, PQC, or PKI code (add `features = ["alloc"]` if you also need `envelope` or `aead::gcm`):

```toml
[dependencies]
crown = { version = "0.31", default-features = false }
```

```rust
use crown::aead::{chacha20poly1305::ChaCha20Poly1305, Aead};
use crown::hash::sha256::sum256;

let digest = sum256(b"hello world");

let key = [0u8; 32];
let nonce = [0u8; 12];
let mut buf = *b"secret payload";
let cipher = ChaCha20Poly1305::new(&key)?;
let tag = cipher.seal_in_place_separate_tag(&mut buf, &nonce, b"aad")?;
cipher.open_in_place_separate_tag(&mut buf, &tag, &nonce, b"aad")?;
```

## Security Posture & Thread Safety

As noted in the disclaimer above, **crown has not undergone a formal third-party security audit**. Within its pure-Rust design, the library applies the following engineering safeguards:

* **Memory safety**: `#![forbid(unsafe_code)]` is enforced across the crate whenever `asm` (and `unstable`) are not enabled.
* **Constant-time software paths**: Pure-Rust implementations avoid secret-dependent table lookups and branches, including 32-bit bitsliced AES (`aes_ct`), Karatsuba carryless GHASH (`ghash_ctmul64`), constant-time `subtle` comparisons, and constant-time BN, EC, and RSA paths (with multiplicative blinding and Bellcore CRT checks for RSA).
* **Zeroization on drop**: Secret keys, cipher/MAC schedules, and DRBG internal state are scrubbed on drop via `zeroize`.
* **CSPRNG & `rand_core` support**: OS-backed randomness is available through `crown::rng::{OsRng, fill_os_random}` (`getrandom`, enabled by `std`) and OS-seeded NIST SP 800-90A `HmacDrbg` / `HashDrbg`, with `rand_core` 0.9 trait adapters (`RandCoreAdapter`) behind `rand-core`.
* **Thread safety**: High-level `envelope::Evp*` types (`EvpHash`, `EvpMac`, `EvpAeadCipher`, `EvpBlockCipher`, `EvpStreamCipher`, `EvpXts`) are `Send + Sync`.
* **Legacy isolation**: Broken and legacy algorithms are excluded by default and require explicit opt-in via `feature = "legacy"`.

## Assembly Acceleration Platform Matrix

Enabling `feature = "asm"` activates hand-tuned assembly routines only on targets whose ABI and assembler match the committed ELF assembly modules. All other targets compile cleanly and automatically fall back to the constant-time pure-Rust implementations.

| Architecture | Supported OS (`feature = "asm"`) | Internal `cfg` gate | Runtime dispatch / notes |
|---|---|---|---|
| `x86_64` | Linux, Android, BSDs (ELF / System V AMD64) | `crown_x86_64_asm` | CPUID dispatch (AES-NI, VAES/AVX-512, AVX2, SHA-NI, ADX/BMI2, SSE4.1) |
| `aarch64` | Linux, Android (ELF / AAPCS64) | `crown_aarch64_asm` | `getauxval` / `MIDR_EL1` dispatch (ARMv8 Crypto, PMULL, SHA3, SM3/SM4, SVE, NEON) |
| `riscv64` | Linux, Android (ELF / LP64D) | `crown_riscv64_asm` | `riscv_hwprobe` / CSR dispatch (`Zkn`, `Zbc`/`Zbkb`, Vector Crypto `Zvk*`) |
| macOS, Windows, WASM, and other targets | — | *(pure Rust)* | Automatic fallback to constant-time pure-Rust implementations |

## License & Third-Party Notices

`crown` is licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE).

Full third-party attributions and license notices are maintained in [NOTICE](NOTICE) (also packaged in `crown/NOTICE` for crates.io distributions), covering:

* [OpenSSL](https://github.com/openssl/openssl) (Apache-2.0)
* [BoringSSL](https://boringssl.googlesource.com/boringssl/) (ISC / OpenSSL / BoringSSL)
* [CRYPTOGAMS](https://github.com/dot-asm/cryptogams) (CRYPTOGAMS / Apache-2.0 via OpenSSL 3.x)
* [Go `crypto/*`](https://github.com/golang/go/tree/master/src/crypto) and [`golang.org/x/crypto`](https://github.com/golang/crypto) (BSD-3-Clause)
* [LibTomCrypt](https://github.com/libtom/libtomcrypt) (Unlicense / Public Domain)
* [BearSSL](https://bearssl.org/) (MIT)
