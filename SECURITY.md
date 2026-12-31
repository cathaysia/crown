# Security Policy

## Supported Versions

Security fixes are applied to the `master` branch and released on the current `0.x` minor release line (`0.35.x`). Older minor releases are not backported.

| Version | Supported |
| --- | --- |
| `0.35.x` (`master`) | Yes |
| `< 0.35.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately using GitHub Security Advisories:

- <https://github.com/cathaysia/crown/security/advisories/new>

### What to Include

To help us reproduce and assess the issue quickly, please include:

- Affected crate(s) (`crown`, `crown-rustls`, `crown-bin`, `crown-cabi`, or `crown-wasm`) and version or commit SHA.
- Enabled Cargo features (e.g. default features, `asm-experimental`, `tls12`, `--no-default-features`) and target architecture/OS.
- A concise description of the issue and its security impact (e.g. key recovery, signature forgery, authentication bypass, side channel, panic/DoS on untrusted input).
- A minimal proof of concept, test vector, or fuzzing crash artifact demonstrating the bug.
- Any suggested mitigation or patch, if available.

### Response & Disclosure Timeline

As an open-source project maintained on a best-effort basis, we aim to meet the following timelines:

1. **Acknowledgment**: within 72 hours (3 business days) of submission.
2. **Initial triage & severity assessment**: within 7 days.
3. **Fix & coordinated disclosure**: we will work with the reporter on a remediation plan and release timeline, targeting public disclosure once a patched release is available (or within 90 days of report receipt, whichever comes first).
4. **Advisory publication**: confirmed vulnerabilities will be published via a GitHub Security Advisory (with CVE assignment where applicable) and submitted to the RustSec Advisory Database.

## Security Posture & Audit Status

> [!IMPORTANT]
> **`crown` and `crown-rustls` have not yet undergone a formal third-party cryptographic security audit.** Evaluate your threat model carefully before deploying in high-assurance production environments.

Within its design, the workspace applies the following defense-in-depth engineering safeguards:

- **Tiered hardware acceleration & scoped `unsafe`**: default builds (`feature = "asm"`) restrict `unsafe` code to cross-OS `core::arch` SIMD intrinsics and vetted Tier-1 flat-buffer ELF symmetric/hash/AEAD kernels, while complex variable-limb, elliptic-curve, wide-vector, and `riscv64` assembly backends require explicit opt-in via `feature = "asm-experimental"` (and pure-Rust builds remain selectable via `default-features = false`).
- **Constant-time software & hardware fallbacks**: pure-Rust code paths avoid secret-dependent branches and secret-indexed table lookups — including bitsliced AES (`aes_ct`), bitsliced SM4 and Serpent, constant-time ARIA S-box scans, constant-time Camellia and Twofish S-box scans, Karatsuba carryless GHASH (`ghash_ctmul64`), `subtle` constant-time comparisons, constant-time big-integer / elliptic-curve / ECDSA / SM2 scalar arithmetic, RSA multiplicative blinding with a pre-unblinding Bellcore check and implicit-rejection PKCS#1 v1.5 session-key decryption, and Lucky13-resistant CBC-HMAC — and non-constant-time T-table AES assembly is excluded so CPUs without hardware AES instructions fall back to constant-time bitsliced AES.
- **ELF control-flow notes**: generated assembly prefixes symbols with `crown_asm_` and marks them `STV_HIDDEN`. `x86_64` objects carry CET `endbr64` and `.note.gnu.property`. AArch64 objects carry `bti c` (`hint #34`) and a BTI `.note.gnu.property` (`GNU_PROPERTY_AARCH64_FEATURE_1_BTI`). Every object has a non-executable `.note.GNU-stack`. See [docs/asm-manifest.md](docs/asm-manifest.md).
- **Hardened signature defaults**: RFC 6979 deterministic ECDSA signing avoids nonce-reuse pitfalls, and `crown::ed25519` provides strict signature verification (`verify_strict`, rejecting non-canonical encodings and small-order torsion points) alongside randomized batch verification (`verify_batch`). Batch verification uses an odd 128-bit weight per signature and matches `verify_strict` on mixed-order torsion (it does not reduce `z*k` modulo `L` before the point multiplication).
- **Secret zeroization**: `zeroize` scrubs secret keys, cipher and MAC schedules, hash chaining buffers, DRBG state, `Bn` and Montgomery limbs, ML-KEM private encodings, ML-DSA seeds and signing masks, SLH-DSA private keys and WOTS secrets, and C-ABI buffers that returned private material.
- **Three-tier namespace & legacy isolation**: Modern, safe-by-default algorithms sit at the crate root (`crown::*`); unauthenticated, one-time, or misuse-prone building blocks live explicitly under `crown::hazmat::*`; and cryptographically weak or broken algorithms are both excluded by default (`feature = "legacy"`) and quarantined under `crown::legacy::*` (including `Evp*LegacyExt` extension traits), preventing Cargo feature unification from silently exposing broken primitives in top-level modules. Downstream projects can audit or forbid risky primitives directly via import path (`rg "crown::(hazmat|legacy)::"` or Clippy `disallowed-types` / `disallowed-methods`).
- **Continuous verification**: CI runs scheduled `libFuzzer` targets (seeded from `fuzz/seed_corpus/`, package `crown-fuzz` enables `asm-experimental` on `crown`) across cryptographic primitives, ASN.1/X.509/PKI parsers, `crown-rustls`, and `crown-cabi`; AddressSanitizer on `crown`, `crown-rustls`, and `crown-cabi`; `s390x` big-endian tests under qemu-user; and macOS/Windows unit tests for the `core::arch` paths. `cargo-deny` checks dependencies, advisories, licenses, and sources. Details are in [docs/threat-model.md](docs/threat-model.md).

## Pre-1.0 / 1.0 Stability and Maintenance

`crown` is **pre-1.0**. The public API can change in any `0.y` release. That includes types under `crown::*`, not only `hazmat` and `legacy`.

### What 0.x guarantees today

- Security fixes land on `master` and ship in the current minor line (`0.35.x`).
- Older minors are not supported and are not backported. See the table at the top of this file.
- There is no long-term support branch.

### Target criteria for 1.0

1.0 is the release that starts the SemVer guarantee for the recommended surface (`crown::*` excluding `hazmat` and `legacy`). It is not scheduled. Shipping it requires all of the following:

- A written stability policy: breaking changes to documented `crown::*` items only in a new major version. `hazmat` and `legacy` stay explicitly unstable, or move behind a documented compatibility promise of their own.
- An independent third-party cryptographic review of the recommended algorithms, the Tier-1 assembly and intrinsic dispatch, the X.509 verifier, and `crown-rustls`, with the report and the fixes published. This review has **not** been done.
- The limits in [docs/threat-model.md](docs/threat-model.md) still match the source (parser caps, constant-time fallbacks, zeroization, ELF notes).
- A stated MSRV policy. The current MSRV is Rust 1.95.

FIPS 140-3 and machine-checked proofs are **not** 1.0 criteria. The project does not claim either.

### After 1.0

- Security fixes go to the latest minor of the supported major, then out in a patch release.
- The 1.0 release notes will name the support window for that major (which minors receive backports, and for how long). Until that note exists, do not assume an LTS branch.
- `0.x` stops receiving fixes once `1.0.0` is published.
- A vulnerability in `legacy`, or a misuse of `hazmat`, is still out of scope unless it also breaks a recommended API.

## Out of Scope / Non-Goals

The following are outside the security boundary of this project and are generally not treated as vulnerabilities:

- **Legacy algorithms (`crown::legacy::*`, `feature = "legacy"`)**: algorithms isolated under `crown::legacy` and gated behind `feature = "legacy"` (such as MD2, MD4, MD5, RIPEMD-160, Whirlpool, MDC-2, DES, 3DES, DESX, Blowfish, CAST5, IDEA, RC2, RC4, ECB/CFB/OFB modes, CBC-HMAC, PBKDF1, and DSA) are provided solely for legacy format interoperability and are cryptographically weak or broken by design.
- **Unoptimized debug builds**: builds compiled without optimizations (`opt-level = 0`) can defeat constant-time compiler guarantees; security-sensitive deployments must use release builds.
- **Physical and microarchitectural side channels**: power analysis, electromagnetic emanations, acoustic cryptanalysis, fault injection, Rowhammer, and hardware/CPU speculative-execution vulnerabilities beyond standard software constant-time discipline.
- **Application-level misuse of low-level primitives**: nonce reuse in AEAD or stream ciphers, weak caller-supplied entropy, or disabling certificate / hostname verification in TLS callers.
