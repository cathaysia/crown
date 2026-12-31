# Assembly manifest

ELF assembly in `crown` is frozen output of upstream perlasm, not a live
submodule. OpenSSL and BoringSSL CVEs that change those scripts do not appear
in `crown` until someone regenerates and reviews the diff. This page is the
list of inputs, the hardening pass, and the checks to run after a refresh.
Dispatch behavior is in [architecture.md](architecture.md).

## Licenses

Attribution is in [NOTICE](../NOTICE) (and `crown/NOTICE` on crates.io):

| Upstream | License | What crown takes |
|---|---|---|
| OpenSSL 3.5.8 | Apache-2.0 | Almost every perlasm module under `jsasm/src/` and `crown/asm/` |
| OpenSSL **master** `crypto/ml_dsa/asm/ml_dsa_ntt-x86_64.pl` | Apache-2.0 | ML-DSA AVX2 NTT. The 3.5.8 tree predates the script. See `crown/src/ml_dsa/NOTES.md` |
| BoringSSL `crypto/cipher/asm/chacha20_poly1305_x86_64.pl` | Apache-2.0 (that file); BoringSSL tree is ISC / OpenSSL / BoringSSL | Stitched ChaCha20-Poly1305, `x86_64` only |
| CRYPTOGAMS | CRYPTOGAMS license, and Apache-2.0 via OpenSSL 3.x | Original author of the perlasm bodies |

Do not drop copyright headers when regenerating.

## Generators

| Step | Tool | Output |
|---|---|---|
| `x86_64` (except ML-DSA) | TypeScript in `jsasm/src/**/x86_64.ts`, translated by `jsasm/lib/x86_64-xlate.ts` when `deno task gen` runs. Pins: ELF / System V (`$win64=0`), stock AVX/ADX probes | `crown/asm/**/x86_64.s` |
| ML-DSA NTT | Frozen `perl … elf` text checked into `jsasm/src/ml_dsa/ntt_x86_64.ts`. Not re-run by Deno. Needs `CC=gcc` so the AVX2 probe does not emit `ud2` | `crown/asm/ml_dsa/ntt_x86_64.s` |
| AArch64 | `scripts/gen-aarch64-asm.py` runs perlasm for `linux64`, preprocesses (`-I crypto`, `__ASSEMBLER__`), writes `jsasm/src/**/aarch64.ts` | then `deno task gen` |
| RISC-V | `scripts/gen-riscv64-asm.py` embeds `linux64` (or `zvkb`) perl text with no cpp. Comment lines that look like `# if` gain one extra `#` so LLVM < 20 does not treat them as directives (`aes-riscv64.ts`, 2 lines) | then `deno task gen` |

`jsasm/gen.ts` (`deno task gen`) walks `jsasm/src/**/*.ts`, tags local labels
(`jsasm/lib/tag_labels.ts`), runs `hardenAssembly`, and writes
`crown/asm/<same-relative-path>.s`. `deno task check` fails if the committed
`.s` files drift. Rust includes them with `global_asm!(include_str!(...crown/asm/...))`;
`build.rs` only sets `crown_*_asm` cfgs. There is no `crown-derive` crate.

Default `OPENSSL_SRC` for the Python generators is `../crown-ref/openssl`.
That tree is not inside this repository.

## Hardening pass

`jsasm/lib/harden_asm.ts` (`hardenAssembly`) is mandatory. It is not optional
post-processing:

1. Prefix every global, common, extern, and the cross-module symbols
   (`OPENSSL_ia32cap_P`, `OPENSSL_armcap_P`, `OPENSSL_armv8_rsa_neonized`,
   `bn_sqr8x_internal`, `bn_sqrx8x_internal`, and the ML-DSA zeta table) with
   `crown_asm_`.
2. Emit `.hidden` for every `.globl` / `.comm` (`STV_HIDDEN`).
3. On `x86_64`, give each global function `.cfi_startproc`, `endbr64`, and
   `.cfi_endproc`. Append a CET `.note.gnu.property` (property `0xc0000002`,
   value `3` = IBT|SHSTK) when the body does not already have one.
4. On AArch64, give each `%function` entry (including local handlers and
   contiguous `.L*` aliases) `.cfi_startproc`, `hint #34` (`bti c`), and
   `.cfi_endproc`. Append a BTI `.note.gnu.property` (property `0xc0000000`,
   value `1`) when absent.
5. Append `.section .note.GNU-stack,"",@progbits` when absent. RISC-V gets
   steps 1, 2, and 5 only.

## Module table

Tier 1 ships in default `asm` on ELF. Tier 2 needs `asm-experimental`.
"Rust" means a `core::arch` intrinsic path also exists on non-ELF
`x86_64`/`aarch64` (see [architecture.md](architecture.md)); it is not a
second copy of the perl.

### Tier 1 — `x86_64` ELF (System V)

| Upstream | `jsasm/src` | Dispatch |
|---|---|---|
| `crypto/aes/asm/aesni-x86_64.pl` | `block/aes/aesni/x86_64.ts` | live (block, CTR, CBC, CCM, OCB3, XTS, ECB) |
| `crypto/aes/asm/vpaes-x86_64.pl` | `block/aes/vpaes/x86_64.ts` | live below AES-NI; bitsliced AES below SSSE3 |
| `crypto/modes/asm/aesni-gcm-x86_64.pl` | `aead/gcm/x86_64.ts` | live AES-GCM stitch |
| `crypto/modes/asm/ghash-x86_64.pl` | `block/aes/gcm/x86_64.ts` | live `gcm_init_avx` / `gcm_ghash_avx` |
| `crypto/chacha/asm/chacha-x86_64.pl` | `stream/chacha20/x86_64.ts` | live |
| BoringSSL `chacha20_poly1305_x86_64.pl` | `aead/chacha20poly1305/x86_64.ts` | live; SSE4.1/AVX2 choice is in Rust |
| `crypto/poly1305/asm/poly1305-x86_64.pl` | `mac/poly1305/x86_64.ts` | live |
| `crypto/sha/asm/sha512-x86_64.pl` (`$SZ==4` and `$SZ==8`) | `hash/sha256/block/x86_64.ts`, `hash/sha512/block/x86_64.ts` | live |
| `crypto/sha/asm/keccak1600-x86_64.pl` | `hash/sha3/x86_64.ts` | live `SHA3_absorb` / `SHA3_squeeze` |
| `crypto/x86_64cpuid.pl` | `utils/cpuid/x86_64.ts` | live `OPENSSL_ia32cap_P` |

### Tier 2 — `x86_64` ELF

| Upstream | `jsasm/src` | Dispatch |
|---|---|---|
| `crypto/bn/asm/x86_64-mont.pl` | `bn/x86_64.ts` | live `bn_mul_mont` |
| `crypto/bn/asm/x86_64-mont5.pl` | `bn/mont5_x86_64.ts` | live `bn_power5` / gather5 |
| `crypto/bn/asm/rsaz-x86_64.pl` | `bn/rsaz_x86_64.ts` | live 512-bit RSAZ |
| `crypto/bn/asm/rsaz-avx2.pl` | `bn/rsaz_avx2_x86_64.ts` | live 1024-bit RSAZ |
| `crypto/ec/asm/x25519-x86_64.pl` | `ed25519/x86_64.ts` | live fe51 (Ed25519) and fe64 (X25519) |
| `crypto/ec/asm/ecp_nistz256-x86_64.pl` | `ec/nistz256/x86_64.ts` | live P-256 |
| `crypto/ml_dsa/asm/ml_dsa_ntt-x86_64.pl` (master) | `ml_dsa/ntt_x86_64.ts` | live AVX2+BMI2 NTT |
| `crypto/sm3/asm/sm3-x86_64.pl` | `hash/sm3/x86_64.ts` | live |
| `crypto/sm4/asm/sm4-x86_64.pl` | `block/sm4/x86_64.ts` | live |
| `crypto/aes/asm/aesni-xts-avx512.pl` | `block/aes/xts_avx512/x86_64.ts` | live when VAES+AVX-512 and the key is 128 or 256 bits |

Not generated: `aes-gcm-avx512.pl`, `keccak1600x4-avx512vl.pl`, and the
`rsaz-{2k,3k,4k}-{avx512,avxifma}.pl` family. CI machines cannot execute
those ISA extensions end to end.

### Tier 1 — AArch64 ELF (AAPCS64)

| Upstream | `jsasm/src` | Dispatch |
|---|---|---|
| `crypto/sha/asm/sha512-armv8.pl` | `hash/sha256/block/aarch64.ts`, `hash/sha512/block/aarch64.ts` | live |
| `crypto/sha/asm/keccak1600-armv8.pl` | `hash/sha3/aarch64.ts` | live absorb/squeeze |
| `crypto/aes/asm/aesv8-armx.pl` | `block/aes/aesv8/aarch64.ts` | live behind `ARMV8_AES` |
| `crypto/modes/asm/ghashv8-armx.pl` | `block/aes/gcm/aarch64.ts` | live behind `ARMV8_PMULL` |
| `crypto/modes/asm/aes-gcm-armv8_64.pl`, `aes-gcm-armv8_64-unroll8_64.pl` | `aead/gcm/aarch64.ts`, `aead/gcm/aarch64_unroll8.ts` | live; unroll8 chosen from `MIDR_EL1` |
| `crypto/chacha/asm/chacha-armv8.pl`, `chacha-armv8-sve.pl` | `stream/chacha20/aarch64.ts`, `stream/chacha20/aarch64_sve.ts` | live (SVE, else NEON) |
| `crypto/poly1305/asm/poly1305-armv8.pl` | `mac/poly1305/aarch64.ts` | live |

ChaCha20-Poly1305 on AArch64 is the two primitives above, not a stitch.
BoringSSL is not in the vendored reference tree.

### Tier 2 — AArch64 ELF

| Upstream | `jsasm/src` | Dispatch |
|---|---|---|
| `crypto/bn/asm/armv8-mont.pl` | `bn/aarch64.ts` | live |
| `crypto/ec/asm/ecp_nistz256-armv8.pl` | `ec/nistz256/aarch64.ts` | live |
| `crypto/sm3/asm/sm3-armv8.pl` | `hash/sm3/aarch64.ts` | live behind `ARMV8_SM3` |
| `crypto/sm4/asm/sm4-armv8.pl` | `block/sm4/aarch64.ts` | live behind `ARMV8_SM4` |
| `crypto/aes/asm/vpaes-armv8.pl` | `block/aes/vpaes/aarch64.ts` | assembled, **not** dispatched (no QEMU CPU drops AES) |
| `crypto/sm4/asm/vpsm4-armv8.pl`, `vpsm4_ex-armv8.pl` | `block/sm4/vpsm4_aarch64.ts`, `block/sm4/vpsm4_ex_aarch64.ts` | assembled, **not** dispatched |
| `crypto/ec/asm/ecp_sm2p256-armv8.pl` | `ec/sm2p256_aarch64.ts` | assembled, **not** dispatched |

### Tier 2 — `riscv64` ELF (LP64D, Linux/Android)

| Upstream | `jsasm/src` | Dispatch |
|---|---|---|
| `crypto/aes/asm/aes-riscv64-zkn.pl` | `block/aes/riscv64/zkn.ts` | live `Zkn` |
| `crypto/aes/asm/aes-riscv64-zvkned.pl` | `block/aes/riscv64/zvkned.ts` | live vector AES |
| `crypto/aes/asm/aes-riscv64-zvkb-zvkned.pl` | `block/aes/riscv64/zvkb_zvkned_ctr32.ts` | live CTR |
| `crypto/aes/asm/aes-riscv64-zvbb-zvkg-zvkned.pl` | `block/aes/riscv64/zvbb_zvkg_zvkned_xts.ts` | live XTS |
| `crypto/modes/asm/ghash-riscv64.pl` | `block/aes/gcm/riscv64_zbc.ts` | live `Zbc` |
| `crypto/modes/asm/ghash-riscv64-zvkb-zvbc.pl` | `block/aes/gcm/riscv64_zvkb_zvbc.ts` | live |
| `crypto/modes/asm/ghash-riscv64-zvkg.pl` | `block/aes/gcm/riscv64_zvkg.ts` | live |
| `crypto/modes/asm/aes-gcm-riscv64-zvkb-zvkg-zvkned.pl` | `aead/gcm/riscv64.ts` | live stitch |
| `crypto/sha/asm/sha256-riscv64-zvkb-zvknha_or_zvknhb.pl` | `hash/sha256/block/riscv64.ts` | live |
| `crypto/sha/asm/sha512-riscv64-zvkb-zvknhb.pl` | `hash/sha512/block/riscv64.ts` | live |
| `crypto/sm3/asm/sm3-riscv64-zvksh.pl` | `hash/sm3/riscv64.ts` | live |
| `crypto/sm4/asm/sm4-riscv64-zvksed.pl` | `block/sm4/riscv64.ts` | live |
| `crypto/chacha/asm/chacha-riscv64-v-zbb.pl` (base and `zvkb`) | `stream/chacha20/riscv64.ts`, `stream/chacha20/riscv64_zvkb.ts` | live |
| `crypto/riscv64cpuid.pl` | `utils/cpuid/riscv64.ts` | `riscv_vlen_asm` only; memcmp/cleanse stay Rust |
| `crypto/aes/asm/aes-riscv32-zkn.pl` | `block/aes/riscv64/aes_rv32_zkn.ts` | assembled, **not** dispatched (no RV32 target) |

RISC-V does not self-dispatch inside the `.s` file. Rust reads
`riscvcap` and calls one body. Without `Zkn`, AES stays on bitsliced Rust.

Pruned and not regenerated: T-table AES (`aes-x86_64.pl`, `aes-riscv64.pl`,
`bsaes-*`), RC4, MD5, SHA-1, Whirlpool, Camellia assembly, GF2m, and the
AES-CBC-HMAC stitches. Those algorithms are pure Rust.

## CVE refresh checklist

Do this when an OpenSSL or BoringSSL advisory touches a script in the tables,
or on a periodic diff against OpenSSL 3.5.x and the ML-DSA master script.

1. Record the upstream commit and the advisory id. Diff that perlasm file
   against the script that produced the committed `jsasm/src` body. Ignore
   only the pins this tree documents (ELF/`linux64`, `$win64=0`, the RISC-V
   `# if` comment prefix, and the hardening pass). Any arithmetic, register,
   or counter change is in scope.
2. Regenerate the affected architecture:
   - AArch64: `scripts/gen-aarch64-asm.py <module>` (or `--check` after).
   - RISC-V: `scripts/gen-riscv64-asm.py <module>`.
   - ML-DSA: `CC=gcc perl crypto/ml_dsa/asm/ml_dsa_ntt-x86_64.pl elf`, then
     replace the string in `jsasm/src/ml_dsa/ntt_x86_64.ts`. Confirm the
     output contains no `ud2`.
   - Other `x86_64`: edit the `.ts` only if the perl change is real; xlate
     runs at the next step.
3. From `jsasm/`:

   ```sh
   deno task gen && deno task test && deno task check
   ```

   `gen` rewrites `crown/asm`. `test` covers `harden_asm` and label tagging.
   `check` fails if a `.s` file was edited by hand.

4. Symbol hygiene on the generated objects (prefixes are applied by `gen`,
   so this is a regression check). Empty output is success. In ripgrep,
   `-L` follows symlinks; the flag that lists files **without** a match is
   `--files-without-match`.

   ```sh
   rg -N --glob '*.s' '^\.(globl|global|comm)[[:space:]]+' crown/asm \
     | rg -v 'crown_asm_'
   rg --files-without-match --glob '*.s' 'note\.GNU-stack' crown/asm
   rg --files-without-match --glob '*x86_64.s' 'note\.gnu\.property' crown/asm
   rg --files-without-match --glob '*aarch64.s' 'note\.gnu\.property' crown/asm
   ```

   Every `.globl` / `.comm` symbol must be `crown_asm_…`, and that symbol
   must also appear in a `.hidden` directive. RISC-V objects are not expected
   to contain `.note.gnu.property`.

5. Execute the new code, not just assemble it:

   ```sh
   scripts/check-aarch64.sh                 # CPU=max, asm-experimental
   CPU=cortex-a72 scripts/check-aarch64.sh  # no SHA3/SM4/SVE
   scripts/check-riscv64.sh                 # qemu max; set CAPS for Zkn/Zvk*
   cargo test -p crown --features asm-experimental
   ```

   AArch64 and RISC-V need the cross linker and qemu-user named in those
   scripts. `CPU=cortex-a72` is what exercises the scalar fallbacks inside
   the AArch64 modules.

6. Read the `git diff` of `crown/asm` and `jsasm/src` before committing.
   A CVE port that only reformats whitespace still needs the checklist, but
   it does not need a behavior change in the Rust dispatch.
