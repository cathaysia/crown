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

- [Architecture](docs/architecture.md) — namespace tiers, `no_std` layering, dispatch
- [Threat model](docs/threat-model.md) — side channels, parser caps, what is out of scope
- [Assembly manifest](docs/asm-manifest.md) — upstream perlasm, hardening, CVE refresh
- [Algorithm status](docs/algorithms-status.md) — porting and test-vector snapshot

## Playground

Try Crown online without installation — encrypt, decrypt, hash and more in your browser:

**<https://cathaysia.github.io/crown/>**

## Features

* **Three-tier API hierarchy**: modern, safe-by-default algorithms live at the crate root (`crown::aead`, `crown::hash`, `crown::mac`, `crown::kdf`, `crown::password`, `crown::ed25519`, `crown::ml_kem`, `crown::x509`, `crown::pki`, …); low-level / unauthenticated building blocks live under `crown::hazmat`; broken/obsolete algorithms are isolated under `crown::legacy` *(opt-in `legacy` feature)*
* **First-class documentation**: API reference on [docs.rs](https://docs.rs/crown/latest/crown/), plus the [architecture](docs/architecture.md), [threat model](docs/threat-model.md), and [assembly manifest](docs/asm-manifest.md)
* **`no_std` support**: works in embedded and bare-metal environments
* **Modern cryptographic primitives**: symmetric/asymmetric encryption, hashing, AEAD, post-quantum cryptography, and PKI
* **`rustls` TLS integration**: companion [`crown-rustls`](crown-rustls) crate providing a `rustls::crypto::CryptoProvider` with TLS 1.3 / TLS 1.2, hybrid post-quantum `X25519MLKEM768`, and `crown::x509`-backed certificate verifiers

## Feature Flags

`default = ["std", "asm"]`. That is the fast symmetric, hash, AEAD, MAC, KDF, and RNG core. Passwords, marshaling, classical asymmetric cryptography, post-quantum algorithms, and PKI are opt-in. Enable them together with `features = ["full"]`.

| Feature | Default | Implies | Description |
|---|---|---|---|
| `std` | Yes | `alloc`, `getrandom` | Standard library support and OS CSPRNG |
| `alloc` | via `std` | — | Heap-allocated APIs (`envelope`, `rng::drbg`, `rsa`, `ed448`, `hpke`, `mac::kmac`, `hazmat::{dh, kdf, modes::{cts, ff1, kw}}`, etc.) |
| `getrandom` | via `std` | — | OS CSPRNG (`crown::rng::{OsRng, fill_os_random}` and OS-seeded DRBGs) |
| `rand-core` | No | — | `rand_core` 0.9 trait interoperability (`RandCoreAdapter` and RNG/DRBG traits) |
| `password` | No | `alloc` | Password hashing (`crown::password::{argon2, scrypt, pbkdf2, bcrypt}`) and `crown::hazmat::pbes2` |
| `marshal` | No | — | Hash state serialization and deserialization (`Marshalable`) |
| `asymmetric` | No | — | Classical asymmetric cryptography (`ed25519`, `x25519`, `ecdsa`, `ecdh`, `sm2`, `x448` without `alloc`; plus `rsa`, `ed448`, `hpke`, `hazmat::dh`, and `legacy::dsa` with `alloc`) |
| `pqc` | No | `alloc` | Post-quantum cryptography (`ml_kem`, `ml_dsa`, `slh_dsa`) |
| `pki` | No | `alloc`, `asymmetric` | `x509` and `pki::{asn1, pkcs7, pkcs12, cms, ocsp, cmp, crmf, ts}`. Does **not** enable `pqc`; ML-DSA and SLH-DSA certificates also need `pqc` |
| `full` | No | `std`, `password`, `marshal`, `asymmetric`, `pqc`, `pki`, `asm` | Full modern cryptography suite |
| `platform-cert` | No | `std`, `pki` | OS certificate verification & system root store loading (`x509::Store::system`, modeled after Go `crypto/x509.SystemCertPool`) |
| `asm` | Yes | — | Vetted hardware acceleration: cross-OS `core::arch` SIMD intrinsics + Tier-1 ELF `x86_64`/`aarch64` assembly (see matrix below) |
| `asm-experimental` | No | `asm` | Experimental assembly backends (Montgomery/RSAZ `bn`, `ec`/`nistz256`, `ed25519`/`x25519`, `ml_dsa` NTT, `sm3`, `sm4`, `xts_avx512`, and `riscv64` assembly) |
| `legacy` | No | — | Legacy and cryptographically broken algorithms under `crown::legacy::*` (MD2/MD4/MD5/RIPEMD-160/Whirlpool/MDC-2, DES/3DES/DESX/Blowfish/RC2/RC4/…, ECB/CFB/OFB, CBC-HMAC, PBKDF1, DSA) |

### Minimal `no_std` symmetric-only usage

Disable default features to pull in only pure-Rust symmetric primitives, AEADs (`AesGcm`, `ChaCha20Poly1305`, `AesGcmSiv`, `AesSiv`, `AsconAead128`, etc.), and hashes without `std`, `alloc`, `asm`, asymmetric, PQC, or PKI code (add `features = ["alloc"]` if you also need runtime-dispatched `envelope`):

```toml
[dependencies]
crown = { version = "0.36", default-features = false }
```

The full suite (passwords, asymmetric cryptography, post-quantum, and PKI) is one feature:

```toml
[dependencies]
crown = { version = "0.36", features = ["full"] }
```

PKI without post-quantum algorithms is `features = ["pki"]` (`pki` implies `alloc` and `asymmetric`, not `pqc`).

```rust
use crown::aead::{Aead, ChaCha20Poly1305};
use crown::hash::sha256::sum256;

let digest = sum256(b"hello world");

let key = [0u8; 32];
let nonce = [0u8; 12];
let mut buf = *b"secret payload";
let cipher = ChaCha20Poly1305::new(&key)?;
let tag = cipher.seal_in_place_separate_tag(&mut buf, &nonce, b"aad")?;
cipher.open_in_place_separate_tag(&mut buf, &tag, &nonce, b"aad")?;
```

## TLS Integration (`crown-rustls`)

The companion [`crown-rustls`](crown-rustls) crate integrates `crown` with [`rustls`](https://docs.rs/rustls) 0.23:

* **`rustls::crypto::CryptoProvider`**: backs TLS 1.3 and TLS 1.2 (`tls12`, enabled by default) cipher suites, key exchange, signatures, HMAC/HKDF, and CSPRNG with `crown`.
* **Hybrid post-quantum key exchange**: `X25519MLKEM768` is the first entry in `DEFAULT_KX_GROUPS`. `SECP521R1` is available on `ALL_KX_GROUPS` (`kx_group::SECP521R1`) and is not part of `DEFAULT_KX_GROUPS`.
* **X.509 certificate verification**: provides `crown::x509`-backed `CrownServerCertVerifier` and `CrownClientCertVerifier` implementations.

## Security Posture & Thread Safety

As noted in the disclaimer above, **crown has not undergone a formal third-party security audit**. Within its design, the library applies the following engineering safeguards:

* **Constant-time software & hardware paths**: Pure-Rust implementations avoid secret-dependent table lookups and branches — including 32-bit bitsliced AES (`aes_ct`), bitsliced SM4 and Serpent, constant-time ARIA S-box scans, full-table Camellia and Twofish S-box scans, Karatsuba carryless GHASH (`ghash_ctmul64`), constant-time `subtle` comparisons, constant-time BN, EC, ECDSA/SM2 scalar arithmetic, and RSA paths (multiplicative blinding, a Bellcore check before unblinding, and implicit-rejection PKCS#1 v1.5 session keys) — and hardware AES dispatch never falls back to cache-timing-vulnerable T-table assembly. Legacy CBC-HMAC is Lucky13-resistant and still not recommended.
* **Tiered hardware acceleration**: Default `asm` restricts `unsafe` FFI/SIMD to vetted cross-OS `core::arch` intrinsics and Tier-1 flat-buffer ELF symmetric/hash/AEAD kernels, while complex variable-limb, elliptic-curve, wide-vector, and `riscv64` assembly backends remain opt-in behind `asm-experimental` (and pure-Rust builds remain available via `default-features = false`).
* **Deterministic & strict signatures**: Built-in RFC 6979 deterministic ECDSA signing avoids nonce-reuse pitfalls, and `crown::ed25519` provides both strict single-signature verification (`verify_strict`, rejecting non-canonical encodings and small-order torsion points) and zero-allocation randomized batch verification (`verify_batch`). Batch weights are odd 128-bit scalars so mixed-order torsion cannot pass a check that `verify_strict` rejects.
* **Zeroization on drop**: `zeroize` scrubs secret keys, cipher/MAC schedules, hash chaining state, DRBG state, `Bn` / Montgomery limbs, ML-KEM and ML-DSA private material (including signing masks), SLH-DSA private keys and WOTS secrets, and C-ABI buffers that held private outputs.
* **CSPRNG & `rand_core` support**: OS-backed randomness is available through `crown::rng::{OsRng, fill_os_random}` (`getrandom`, enabled by `std`) and OS-seeded NIST SP 800-90A `HmacDrbg` / `HashDrbg`, with `rand_core` 0.9 trait adapters (`RandCoreAdapter`) behind `rand-core`.
* **Thread safety**: High-level `envelope::Evp*` types (`EvpHash`, `EvpMac`, `EvpXof`, `EvpAeadCipher`, plus `hazmat::envelope::{EvpBlockCipher, EvpStreamCipher, EvpXts}`) are `Send + Sync`.
* **Hazard & legacy namespace isolation**: Low-level/unauthenticated primitives live explicitly under `crown::hazmat::*`, while broken and legacy algorithms are excluded by default and isolated under `crown::legacy::*` behind `feature = "legacy"` (surviving Cargo feature unification).

## Hardware Acceleration Platform Matrix

By default, `crown` enables `feature = "asm"`, activating vetted Tier-1 ELF assembly on supported Linux/Android/BSD `x86_64` and Linux/Android `aarch64` targets and cross-OS `core::arch` hardware intrinsics on macOS and Windows (`x86_64` and `aarch64`): 4-block AES, 8-then-4-block AES-GCM CTR-32, 4-block aggregated GHASH, SHA-256, ARMv8.2 SHA-512 and SHA-3 on AArch64, an SSSE3/AVX2 SHA-512 message schedule on `x86_64`, ChaCha20, Poly1305, and the ML-KEM NTT. AArch64 ELF objects carry a BTI `.note.gnu.property`. Enabling `feature = "asm-experimental"` additionally activates variable-limb Montgomery/RSAZ `bn`, `ec`/`nistz256`, `ed25519`/`x25519`, `ml_dsa` NTT, `sm3`, `sm4`, `xts_avx512`, and `riscv64` assembly. All other targets (or builds with `default-features = false`) compile cleanly and run constant-time pure-Rust implementations.

| Architecture | Supported OS | Feature / internal `cfg` | Runtime dispatch / notes |
|---|---|---|---|
| `x86_64` | Linux, Android, BSDs (ELF / System V AMD64) | `asm` (`crown_x86_64_asm`) | Tier-1 assembly + CPUID dispatch (AES-NI, SSSE3 `vpaes`, AES-GCM, AES-CCM, AES-OCB3, ChaCha20-Poly1305, Poly1305, SHA-256/512, SHA-3, ML-KEM AVX2 NTT) |
| `x86_64` | Linux, Android, BSDs (ELF / System V AMD64) | `asm-experimental` (`crown_x86_64_asm_exp`) | Adds `bn` (`mont`/`mont5`/`rsaz`), P-256 `nistz256`, `ed25519`/`x25519`, `ml_dsa` AVX2 NTT, `sm3`, `sm4`, and VAES/AVX-512 XTS |
| `x86_64` | Windows, macOS | `asm` (`core::arch` intrinsics) | AES-NI (4-block ECB/CBC/CTR; AES-GCM CTR-32 in 8- then 4-block chunks), 4-block PCLMULQDQ GHASH, SHA-256 NI, SSSE3/AVX2 SHA-512 message schedule (scalar rounds; no SHA-512 NI), ChaCha20, Poly1305, ML-KEM AVX2 NTT. No ELF assembly |
| `aarch64` | Linux, Android (ELF / AAPCS64) | `asm` (`crown_aarch64_asm`) | Tier-1 assembly + `getauxval` / `MIDR_EL1` dispatch (ARMv8 AES, PMULL GHASH/AES-GCM, ChaCha20 NEON/SVE, Poly1305, SHA-256/512, SHA-3, ML-KEM NEON NTT). Objects carry AArch64 BTI `.note.gnu.property` and `bti c` landing pads |
| `aarch64` | Linux, Android (ELF / AAPCS64) | `asm-experimental` (`crown_aarch64_asm_exp`) | Adds `bn` (`armv8-mont`), P-256 `nistz256`, `sm3`, and `sm4` assembly |
| `aarch64` | macOS (Apple Silicon), Windows | `asm` (`core::arch` intrinsics) | ARMv8 AES (same 4x/8x GCM CTR pipeline), 4-block PMULL GHASH, SHA-256 (`sha2`), ARMv8.2 SHA-512 and Keccak-f[1600] SHA-3 when `sha3` is advertised (Apple Silicon included), ChaCha20, Poly1305, ML-KEM NEON NTT. No ELF assembly |
| `riscv64` | Linux, Android (ELF / LP64D) | `asm-experimental` (`crown_riscv64_asm`) | Assembly + `riscv_hwprobe` / CSR dispatch (`Zkn`, `Zbc`/`Zbkb`, Vector Crypto `Zvk*`) with constant-time bitsliced AES fallback |
| WASM and other targets | — | *(pure Rust)* | Automatic fallback to constant-time pure-Rust implementations |

Camellia and Twofish evaluate S-boxes with a constant-time scan of the whole table. See [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md), and [docs/asm-manifest.md](docs/asm-manifest.md).

## License & Third-Party Notices

`crown` is licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE).

Full third-party attributions and license notices are maintained in [NOTICE](NOTICE) (also packaged in `crown/NOTICE` for crates.io distributions), covering:

* [OpenSSL](https://github.com/openssl/openssl) (Apache-2.0)
* [BoringSSL](https://boringssl.googlesource.com/boringssl/) (ISC / OpenSSL / BoringSSL)
* [CRYPTOGAMS](https://github.com/dot-asm/cryptogams) (CRYPTOGAMS / Apache-2.0 via OpenSSL 3.x)
* [Go `crypto/*`](https://github.com/golang/go/tree/master/src/crypto) and [`golang.org/x/crypto`](https://github.com/golang/crypto) (BSD-3-Clause)
* [LibTomCrypt](https://github.com/libtom/libtomcrypt) (Unlicense / Public Domain)
* [BearSSL](https://bearssl.org/) (MIT)
