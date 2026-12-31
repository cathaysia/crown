# Threat model

This page states which adversaries the current tree is written against, which
limits the parsers enforce, and which assurances `crown` does **not** claim.
Layout and dispatch are in [architecture.md](architecture.md). Assembly
hardening is in [asm-manifest.md](asm-manifest.md).

`crown` and `crown-rustls` have **not** had a formal third-party cryptographic
audit, **no** FIPS 140-3 certification, and **no** machine-checked proofs of
the implementations. The engineering below is what the source does today. It
is not a validation certificate.

## In scope

The intended adversary is a remote or local software attacker who:

- supplies ciphertexts, signatures, certificates, PKCS#12, CMS, OCSP, CMP, or
  C-ABI buffers;
- measures wall-clock or cache behavior of the pure-Rust and intrinsic paths
  on a release build (`opt-level` > 0);
- links another copy of OpenSSL, BoringSSL, `ring`, or `aws-lc-rs` into the
  same process and tries to interpose assembly symbols.

Defenses below are software only. They assume the compiler, CPU, OS, and
CSPRNG behave as specified.

### Timing and cache

Pure-Rust secret processing avoids secret-indexed tables and secret-dependent
branches on the paths that handle key material:

| Primitive | Mechanism |
|---|---|
| AES | 32-bit bitsliced `aes_ct` (BearSSL layout). No T-table assembly. SSSE3 `vpaes` or hardware AES otherwise |
| SM4 | Table-free bitsliced Canright S-box |
| ARIA | Packed S-boxes scanned with equality masks |
| Camellia | `ct_lookup_u32` reads every SP-table entry; `black_box` blocks a secret-indexed load |
| Twofish | Same full-table scan for `q0`/`q1` and the key-dependent S-boxes |
| Serpent | Bitsliced Boolean S-boxes |
| GHASH | Karatsuba carryless multiply (`ghash_ctmul64`): no tables. Hardware PMULL/PCLMULQDQ when `asm` selects it |
| `Bn` / Montgomery | Fixed-iteration Montgomery exponentiation and modular multiply for private RSA/DH/DSA/EC scalars. RSA/DSA **key generation** is variable-time and runs on data that is public once the key exists |
| Short-Weierstrass and Edwards | Constant-time scalar arithmetic and constant-time table selection |
| ML-KEM | Fujisaki–Okamoto decapsulation returns the implicit-rejection secret without a secret branch on the re-encryption check |
| ML-DSA | Constant-time equality on the signature check; NTT arithmetic is not a lookup-table S-box |
| CBC-HMAC (`legacy`) | Lucky13: padding checks and HMAC compress a fixed number of blocks for every candidate length in the 255-byte window |
| RSA private ops | Multiplicative blinding (`r^e * c mod n`). The caller may pass an RNG; otherwise the factor is HMAC-SHA256 over a domain separator, the ciphertext, and the private exponent. Moduli `n <= 3` skip blinding |

RSA CRT recomputes `m^e mod n` **before** unblinding (a Bellcore check on the
blinded value, so the public exponentiation does not see the plaintext). A
mismatch retries with blinded exponent `d` and checks again; a second mismatch
returns `DecryptionFailed`. `decrypt_pkcs1v15_session_key` copies a valid
PKCS#1 v1.5 payload into a caller-supplied random key with
`subtle::ConditionallySelectable` and returns `Ok(())` either way. Structural
errors (length, range) still return `Err`. Ordinary `decrypt_pkcs1v15` is not
implicit-rejection: a bad pad returns `Err` after the blinded private
operation.

Ed25519 `verify_strict` rejects non-canonical encodings and small-order `A`
and `R`. `verify_batch` applies those checks to every item, gives each item
an independent odd 128-bit weight (invertible mod the cofactor), and does not
reduce `z*k` modulo `L` before multiplying a mixed-order point. A one-element
batch calls `verify_strict`. An empty batch returns `Ok(())`.

### Untrusted parsers

Hostile certificates and BER/DER are bounded before exponential work:

| Limit | Value | Where |
|---|---|---|
| ASN.1 header nesting | deeper than 96 rejected | `asn1::der` `read_header_depth` |
| Constructed OCTET STRING nesting | deeper than 64 rejected | `collect_octets` |
| PKCS#12 `safeContentsBag` | deeper than 32 rejected | `MAX_SAFE_BAG_DEPTH` |
| X.509 chain DFS states | 512 | `MAX_CHAIN_BUILD_STATES` |
| Signature checks while building a chain | 256 | `MAX_CHAIN_BUILD_SIG_CHECKS` |
| Name-constraint comparisons | 10,000 (CVE-2022-4203) | `MAX_NAME_CONSTRAINT_CHECKS` |
| Policy-tree nodes, including the initial policy set | 1,024 (CVE-2023-0464) | `MAX_POLICY_NODES` |
| PBE / PKCS#12 MAC iterations | `0` or more than 2,000,000 rejected | `MAX_PBE_ITERATIONS` |
| RSA modulus and public exponent | at most 16_384 bits | `MAX_RSA_MODULUS_BITS` |
| DH modulus | odd `p`, 512..=16_384 bits | `DhParams::from_components` |
| DSA `p` and `q` | at most 16_384 bits | `DsaParams::from_bn` |

These caps stop the cited OpenSSL denial-of-service patterns. They are not a
claim that every ASN.1 edge matches a named CVE.

### Secret scrubbing

`zeroize` runs on drop or before reuse for:

- symmetric key schedules and MAC keys;
- hash chaining values and partial blocks (SHA-256, SHA-512, SHA-3 / SHAKE,
  BLAKE2, SM3, and the legacy digests that implement `Drop`);
- `HmacDrbg` and `HashDrbg` state;
- `Bn` limbs and `Montgomery` parameters (`n`, `n0`, `r2`);
- ML-KEM private encodings and FO intermediates;
- ML-DSA seeds, `s1`/`s2`/`t0`, and mask-expansion buffers;
- SLH-DSA private-key bytes and WOTS secret buffers. `fors_node` wipes the
  FORS leaf secret after hashing it. `fors_sign` copies that leaf into the
  signature (the signature contains it) and does not scrub the stack copy;
- C-ABI outputs that hold private keys, shared secrets, or decrypted PKCS#12
  / CMS plaintext (`crown-cabi` uses `Zeroizing` / `zeroize` before return).

`Debug` on secret types is redacted. Zeroization is best-effort against
compiler and OS copies; it is not a guarantee about swap, hibernation, or
registers after a move.

### ELF assembly isolation

`jsasm/lib/harden_asm.ts` rewrites every generated `crown/asm/**/*.s` before
it is committed:

- global, common, and extern symbols gain the `crown_asm_` prefix and
  `.hidden` (`STV_HIDDEN`);
- `x86_64` function entries get `endbr64` (`.byte 243,15,30,250`) and a CET
  `.note.gnu.property` (`GNU_PROPERTY_X86_FEATURE_1_AND` = IBT|SHSTK);
- AArch64 function entries, including indirect local handlers, get `hint #34`
  (`bti c`) and a BTI `.note.gnu.property`
  (`GNU_PROPERTY_AARCH64_FEATURE_1_BTI`);
- every object gets `.note.GNU-stack` (non-executable stack).

Linkers drop BTI/CET from the final binary unless every relocatable object
carries the note. RISC-V objects get the prefix, hidden visibility, and the
stack note; they do not get a BTI/CET property note.

## Out of scope

Not treated as vulnerabilities in this project:

- **Physical and microarchitectural attacks** beyond the software discipline
  above: power, EM, acoustics, laser/voltage fault injection (except the RSA
  CRT check described above), Rowhammer, and speculative-execution leaks that
  survive constant-time source.
- **`opt-level = 0`.** Debug builds can reintroduce branches and table lookups
  the release optimizer removes. Deploy release profiles. CI tests the
  cross-OS jobs with `CARGO_PROFILE_TEST_OPT_LEVEL=2` for that reason.
- **`crown::legacy::*`.** Algorithms behind `legacy` are weak or broken on
  purpose (interoperability only). CBC-HMAC's Lucky13 mitigation does not
  make CBC-HMAC a recommended AEAD.
- **`hazmat` misuse.** Nonce reuse, missing authentication, and raw CBC/CTR
  are caller bugs.
- **A weak or mocked RNG**, including tests that pass `ZeroRng`.
- **Disabling certificate or name checks** in a `rustls` client.
- **Formal verification, FIPS 140-3, and a third-party audit.** None of these
  exist for this tree yet. See [SECURITY.md](../SECURITY.md).

## How to use it

Use `crown::aead`, `crown::hash`, `crown::mac`, `crown::kdf`, and
`crown::password` for application data. Use `crown::x509` with an explicit
trust anchor, time, and purpose. Prefer `verify_strict` (or `verify_batch`
with a CSPRNG) for Ed25519. Prefer `decrypt_pkcs1v15_session_key` when the
payload is a session key and the caller already has a random fallback.

Open `crown::hazmat` only to implement a protocol that names the primitive
(QUIC header protection, a specified KDF, finite-field DH). Do not build
"encrypt then hope" out of CBC or CTR.

Enable `legacy` only to read old files or speak an old protocol. Do not use
it for new designs. Do not enable `asm-experimental` unless you accept the
larger `unsafe` assembly surface (big-integer, P-256, X25519, SM3/SM4,
AVX-512, RISC-V). `default-features = false` is the pure-Rust build.

Release builds only. Pin the crate version. Read
[SECURITY.md](../SECURITY.md) before shipping.
