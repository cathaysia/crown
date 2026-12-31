# Changelog

## [0.36.1](https://github.com/cathaysia/crown/compare/v0.36.0...v0.36.1) (2026-12-31)


### Bug Fixes

* **aesni:** skip gcm schedule test when aes-ni is absent ([e0ce1c6](https://github.com/cathaysia/crown/commit/e0ce1c622e6c849e7b0942c50d5c4b9ec5c54073))
* **bn:** reduce wide inputs before montgomery conversion ([dba4ab1](https://github.com/cathaysia/crown/commit/dba4ab18b5a9240bb0819c00bffb95e7d3a2312b))
* **kbkdf:** reject counter widths that do not fit the output ([be1603b](https://github.com/cathaysia/crown/commit/be1603be740984d78ad7f5677fe08114a7cc6938))
* **krb5kdf:** stop n-fold from underflowing on short constants ([069b221](https://github.com/cathaysia/crown/commit/069b221fb7eb782b50144d6179bb8cc8cde8d667))

## [0.36.0](https://github.com/cathaysia/crown/compare/v0.35.0...v0.36.0) (2026-12-31)


### Features

* **cabi:** standardize the c abi and fill core gaps ([dc4ef56](https://github.com/cathaysia/crown/commit/dc4ef56393d4792284f6d4667b9df8987fbbcefe))
* **crown:** slim default features and decouple pki from pqc ([5481113](https://github.com/cathaysia/crown/commit/548111354245c23adcfa818599cf52bcf01877ad))
* **error:** add typed CryptoError kinds and sub-errors ([1db4d92](https://github.com/cathaysia/crown/commit/1db4d9296dd2a8bac6d59180392e554a518b1346))


### Bug Fixes

* **aead:** separate siv inputs and constant-time legacy ciphers ([704a9c8](https://github.com/cathaysia/crown/commit/704a9c8d7864b1c78fcf3c09b0f55c98e21c5990))
* **api:** harden secret ergonomics and public interfaces ([f37b4b3](https://github.com/cathaysia/crown/commit/f37b4b30c20e484ab51135b47ef7b44c55c55d9a))
* **asm:** emit aarch64 bti notes and init ia32cap before asm ([8a1ff88](https://github.com/cathaysia/crown/commit/8a1ff880e306ea0c58a1a3af5b89aecf5330de66))
* **asm:** isolate assembly symbols in jsasm and harden FFI and CPUID ([2a1270a](https://github.com/cathaysia/crown/commit/2a1270abfac1718e5f780559d90bb4ca5d80ed80))
* **asymmetric:** match strict edwards batch checks and scrub secrets ([e75ec3d](https://github.com/cathaysia/crown/commit/e75ec3d1bc926acc2eab998bba5a4243f0f41012))
* **bin:** close mmap ub and stop leaking cli secrets ([d933106](https://github.com/cathaysia/crown/commit/d933106b3ee23219716f13f5dcb04c6068d98029))
* **cabi:** keep staticlib crate type to avoid rlib name collision ([5f87f5b](https://github.com/cathaysia/crown/commit/5f87f5b1501635911a3a8875f492db941b7cd0d7))
* **cabi:** scrub ffi secrets and tighten wasm bounds ([a40df10](https://github.com/cathaysia/crown/commit/a40df10c00d0b3f788d1b6526a3c5afd83f3ad85))
* **ci:** fix x86_64 bn test move, cross-os fixtures, and toml format ([016b0c3](https://github.com/cathaysia/crown/commit/016b0c3c706c190dd8c4a006bff95c2e1d94dc91))
* **ci:** use llvm engine and opt-level 1 for coverage ([c6e5e1e](https://github.com/cathaysia/crown/commit/c6e5e1e852ca8fb94689948865b2af9845dac336))
* **hash:** harden digest state, kmac-xof, and bcrypt checks ([5df2280](https://github.com/cathaysia/crown/commit/5df228063f568fdf9e8cf83925dfaec22adf0366))
* **pki:** close timestamp, cms, and x509 verification gaps ([ef49e31](https://github.com/cathaysia/crown/commit/ef49e31f99a1c227e5653307453c5eb1646bed6f))
* **rsa:** close constant-time leaks in bignum, keys, and DSA ([e1297a7](https://github.com/cathaysia/crown/commit/e1297a77a56cf31031f3dc989d13f11aa7167814))
* **rustls:** harden stapled revocation, key policy, and secp521r1 ([1d00b83](https://github.com/cathaysia/crown/commit/1d00b837006735fdf2008f0a31f5ab139d935b9a))
* **security:** harden constant-time crypto, X.509/rustls, API hygiene, and C/WASM boundaries ([c563c37](https://github.com/cathaysia/crown/commit/c563c37e7d15c787aadf53a935274471bef4255a))
* **simd:** pipeline aes-gcm ctr and add sha3 and sha512 intrinsics ([f8ccebe](https://github.com/cathaysia/crown/commit/f8ccebe7b9b08072e703dfad7cea08dd3481c2fd))

## [0.35.0](https://github.com/cathaysia/crown/compare/v0.34.0...v0.35.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **api:** organize `crown` into a three-tier public namespace hierarchy (`crown::*` recommended modules, `crown::hazmat::*` low-level/unauthenticated/protocol primitives, and opt-in `crown::legacy::*` broken/obsolete algorithms); rename `password_hash` to `password`, merge `drbg` into `rng::drbg`, group auxiliary PKI protocols under `crown::pki::*` (keeping `crown::x509` at top level), move `HashFactory`/`HmacFactory` to `crown::envelope`, and isolate hazmat/legacy `Evp*` constructors behind `Evp*HazmatExt` and `Evp*LegacyExt` traits ([526ed28](https://github.com/cathaysia/crown/commit/526ed28b7cd7426bcfa38fc113bf107f8c757b52))


### Features

* **x509:** add Go-modeled platform-cert OS trust store and verifier support ([a59c9f2](https://github.com/cathaysia/crown/commit/a59c9f27b5bd7b9239149e932457c1a232637f3d))


### Bug Fixes

* **ci:** fix toml formatting, unstable feature gate, miri toolchain, and windows pem tests ([634ae71](https://github.com/cathaysia/crown/commit/634ae714314a8432c3f649e91f9663a1d3204a07))
* **tests:** remove unused import and dead helpers in asm-experimental tests ([0e748c5](https://github.com/cathaysia/crown/commit/0e748c54c0e202d992a0b94123dadd15ae6e0508))
* **workspace:** self-contain crown crate package, encapsulate VerifyResult, enforce CI MSRV, and add #[must_use] ([c2b74ee](https://github.com/cathaysia/crown/commit/c2b74ee93de6ce372e9b78a0308a7f42edfffee4))
* **x86_64:** resolve clippy and rustdoc warnings on linux x86_64 ([66d9bb0](https://github.com/cathaysia/crown/commit/66d9bb0075297ac999b215b65f40a4e113f4a557))

## [0.34.0](https://github.com/cathaysia/crown/compare/v0.33.0...v0.34.0) (2026-12-26)


### Features

* **crown:** enable bare-metal no_std, Copy CryptoError, typed hashes, and stack EC ([27d1bd6](https://github.com/cathaysia/crown/commit/27d1bd6aaae7e7bd4c2969bd1120fdedc1e4eaa3))

## [0.33.0](https://github.com/cathaysia/crown/compare/v0.32.0...v0.33.0) (2026-12-26)


### Features

* **asm:** add core::arch SIMD intrinsics for ChaCha20, SHA-512, ML-KEM NTT, and Poly1305 ([53ff375](https://github.com/cathaysia/crown/commit/53ff375d77d5010eeddb4d34d48c5951a949bd01))
* **asm:** add cross-OS core::arch AES, GHASH, and SHA-256 intrinsics ([c1e61e6](https://github.com/cathaysia/crown/commit/c1e61e630503ea2710e445c52d9ca24b4020ef80))
* **crown-rustls:** add RFC 9180 HPKE, session Ticketer, OCSP stapling, and ring interop ([50e10e7](https://github.com/cathaysia/crown/commit/50e10e74880c1936c1ec70abfea5162281fd4ff2))
* **crown-rustls:** implement rustls CryptoProvider and x509 cert verifiers ([df9d7c7](https://github.com/cathaysia/crown/commit/df9d7c7f535d2290197bef2d1d0eae0e1391118b))
* **ecdsa:** add constant-time scalar math and RFC 6979 deterministic signing ([8fefebc](https://github.com/cathaysia/crown/commit/8fefebc9a0f51aff9742d43d9ac4f0971a2b7ce1))
* **ed25519:** add verify_strict, verify_batch, and update README ([a93580c](https://github.com/cathaysia/crown/commit/a93580c08a8360026c3698807352c5496e9168f3))
* **eddsa:** add Ed25519ctx/ph, Ed448 strict/batch verify, and CT timing harness ([e3ae2b1](https://github.com/cathaysia/crown/commit/e3ae2b173f5e2306e28d2663ef3a37f6835c169c))


### Bug Fixes

* **crypto:** finish constant-time scalar ops in RSA, nistz256, SM2 KAP, and DSA ([c7ddd8a](https://github.com/cathaysia/crown/commit/c7ddd8ac585d9ec1cf848e4ced62a007d3a0a5c0))
* **crypto:** harden EC scalar masking, verify_batch weights, and test suites ([265626a](https://github.com/cathaysia/crown/commit/265626a80f24d58f3f54e0998e6576e4b54494e0))
* **review:** harden x509 signature errors, crown-rustls ed25519 strict verify, and test assertions ([6209f30](https://github.com/cathaysia/crown/commit/6209f30e3eda51314952fba6e66f195f06068a1c))
* **security:** update anyhow for RUSTSEC-2026-0190 and refine deny.toml ([2725874](https://github.com/cathaysia/crown/commit/27258746bf9abb8d9a11c7665a24817345c0985c))
* **zeroize:** zeroize kdf, modes, and password_hash secret state ([ce3b8ee](https://github.com/cathaysia/crown/commit/ce3b8ee41f2bc4e68da19bbfc2cb4df84af6f3df))

## [0.32.0](https://github.com/cathaysia/crown/compare/v0.31.1...v0.32.0) (2026-12-25)


### Features

* **crown:** add OsRng, rand_core 0.9 interop, and OS-seeded DRBGs ([1d86d70](https://github.com/cathaysia/crown/commit/1d86d705524b50659c0f9ee9f5d776722bae3278))
* **crown:** make Padding, AesSiv, and envelope Evp types Send + Sync ([d9866f6](https://github.com/cathaysia/crown/commit/d9866f614c333c6552823510e8ac0e3b9f2c4237))
* **crown:** wire asymmetric, pqc, and pki feature gates and update ci workflows ([421ece9](https://github.com/cathaysia/crown/commit/421ece99d84de50ce2fa4e46e87eff7f8af3231b))
* **fuzz:** add PKI/ASN.1 fuzz targets, CI matrix, and parser DoS fixes ([c48f031](https://github.com/cathaysia/crown/commit/c48f03128ef98b554f39a96fb72339247e4af555))


### Bug Fixes

* **crown:** drop removed cuda cfg from forbid(unsafe_code) guards ([727ec72](https://github.com/cathaysia/crown/commit/727ec72a9613f077c45d3d8811e7730772421472))
* **crown:** gate aarch64/riscv64 ghash asm on alloc and add AES-SIV envelope boundary tests ([21f5db7](https://github.com/cathaysia/crown/commit/21f5db723820f79f331c21a871875bbce1ef6a2e))
* **crown:** gate x86_64 ELF/SysV assembly behind crown_x86_64_asm cfg ([9f4c984](https://github.com/cathaysia/crown/commit/9f4c9842025b5513c94b95b45b4083acf20c7b59))
* **crown:** harden AEAD bounds, constant-time GHASH, and nonce sampling ([3c0b45e](https://github.com/cathaysia/crown/commit/3c0b45ef709af1e1bc2b603414decb1d16a4775f))
* **crown:** zeroize secret key and cipher state on drop and redact debug output ([f1107b4](https://github.com/cathaysia/crown/commit/f1107b49c6bda1d068b1294cbf9b27dcf3fa5ff1))
* **ec:** make software elliptic curve arithmetic constant-time ([003fe7e](https://github.com/cathaysia/crown/commit/003fe7ef5fd58ac9364865cd670da79830ace873))
* **rsa:** add constant-time bn modexp and rsa side-channel hardening ([b1b687f](https://github.com/cathaysia/crown/commit/b1b687fefc74c827ecd13d7b81057220f9a6aa00))

## [0.31.1](https://github.com/cathaysia/crown/compare/v0.31.0...v0.31.1) (2026-10-11)


### Bug Fixes

* **bench:** correct des key/iv sizes and drop unsupported des-gcm bench ([3564b5c](https://github.com/cathaysia/crown/commit/3564b5c2dbf63b79db385c0cdf14ef74f221c7bc))
* **bn:** keep the mont mul asm off the heap and off sub-8-limb counts ([8399362](https://github.com/cathaysia/crown/commit/83993621b67b7c26565fda55b48e8867e30f630e))

## [0.31.0](https://github.com/cathaysia/crown/compare/v0.30.0...v0.31.0) (2026-10-07)


### Features

* **aead:** fuse the AES-CCM CBC-MAC and CTR passes with aesni_ccm64 ([6066b40](https://github.com/cathaysia/crown/commit/6066b4059ba7a15a461235b1db269f13028c9c60))
* **aead:** fuse the AES-OCB whole-block loop with aesni_ocb_* ([7d27826](https://github.com/cathaysia/crown/commit/7d278260010a4c87ce80198885289a954e0fa15b))
* **asm:** add the riscv64 perlasm generator ([c3e72f6](https://github.com/cathaysia/crown/commit/c3e72f6fe639045cb1578ff8c922ec5bc837b6c8))
* **asm:** detect the riscv64 crypto extensions ([a11326b](https://github.com/cathaysia/crown/commit/a11326b9be1718a7d29c4fd692352a556abb7824))
* **asm:** translate the aarch64 perlasm modules ([3c341ce](https://github.com/cathaysia/crown/commit/3c341ce5c1813466c79b2918af8cfc6e4099107d))
* **asm:** translate the riscv64 perlasm modules ([6b0088f](https://github.com/cathaysia/crown/commit/6b0088f929c1434776a5e3d2a41ad785e607a315))
* **asm:** wire the aarch64 assembly into the dispatch ([1452cea](https://github.com/cathaysia/crown/commit/1452cea4dcfd6e878c9cd1282a8a9b36f59dac0d))
* **asm:** wire the riscv64 assembly into the dispatch ([ab5fe25](https://github.com/cathaysia/crown/commit/ab5fe2568774f773f7bbfaf52fb614c0db89c1dc))
* **hash:** fuse the SHA-3 sponge blocks with SHA3_absorb/SHA3_squeeze ([c4f2d15](https://github.com/cathaysia/crown/commit/c4f2d1507f908f5a9ffeda55200afeff28c3fc50))


### Bug Fixes

* **derive:** tag the riscv perlasm bare local labels ([1a3c944](https://github.com/cathaysia/crown/commit/1a3c944daed67a10e7c1d40cabdfd27e16ba4141))

## [0.30.0](https://github.com/cathaysia/crown/compare/v0.29.0...v0.30.0) (2026-10-07)


### Features

* **aead:** port the shaext/xop/avx2 tiers of the CBC-HMAC-SHA256 stitch ([b743a6a](https://github.com/cathaysia/crown/commit/b743a6abc5ec6fb7d3fb5a6e1508e0291c757d40))
* **asm:** port the full x86_64 tier set for chacha20, SHA-1/2 and nistz256 ([589a999](https://github.com/cathaysia/crown/commit/589a9998f5960359f946d756474a031cd6c3b512))
* **mac:** dispatch the AVX/AVX2/AVX512 poly1305 bodies ([e0f40f6](https://github.com/cathaysia/crown/commit/e0f40f6e566d2e16cf41cfd0a5dd2c8c1da0ad47))
* **modes:** wire the AES-NI and VAES/AVX512 XTS and ECB bulk routines ([9590f8e](https://github.com/cathaysia/crown/commit/9590f8eabfa41dc2309203e359741449be067f56))


### Bug Fixes

* **bench:** repair the pq2 benchmark target ([041e8d3](https://github.com/cathaysia/crown/commit/041e8d3854d5e3ce3a5f27d4624826d8c6f98d2f))
* **derive:** tag the `_*_shortcut` labels alongside the `.L` locals ([ba88ede](https://github.com/cathaysia/crown/commit/ba88edee72b8c273ac72bbe103ac0bf1b94f82a1))

## [0.29.0](https://github.com/cathaysia/crown/compare/v0.28.0...v0.29.0) (2026-10-06)


### Features

* **asm:** dispatch nistz256, RSAZ and ML-DSA NTT ([821da7a](https://github.com/cathaysia/crown/commit/821da7af4dbeef01b591704dfaed245b3c89bf08))
* **cabi:** expose bignum, DH, EC, RSA and raw CBC primitives ([3d640fb](https://github.com/cathaysia/crown/commit/3d640fbca99b6368c88c54b5306398d1b7557945))
* **hash:** close keccak and sha2-256-192 openssl parity gaps ([5ee8e9c](https://github.com/cathaysia/crown/commit/5ee8e9c77f416550269b0c16be61771952332e07))
* **pki:** add asn1, x509, pkcs7 and pkcs12 support ([223a9b8](https://github.com/cathaysia/crown/commit/223a9b881edc281378ea9f4cf08db4391c8442c5))
* **pki:** add name matching, partial chains and lossless extensions ([ed3f296](https://github.com/cathaysia/crown/commit/ed3f2967214e5956d315850fe0bdd48f97b57cda))
* **pki:** add RFC 3161, CMP/CRMF, attribute certificates and CMS extras ([cb31001](https://github.com/cathaysia/crown/commit/cb31001195cf2a8a7d215b677bee9e1cda16ae5a))
* **pki:** add RFC 5280 path validation, OCSP and CMS ([76d423d](https://github.com/cathaysia/crown/commit/76d423d3ee6412b45fa6a28055435350d7439800))
* **pki:** expose ts, cmp, attribute certificates and cms extras in consumers ([0409e3d](https://github.com/cathaysia/crown/commit/0409e3d8394410d9dbdb1d821b782cc5f1ab643c))
* **pki:** expose validation, issuance, cms and ocsp in consumers ([f889cf2](https://github.com/cathaysia/crown/commit/f889cf2e95e8d91cd3d8ef3921eb01a689b2f833))
* **pki:** wire x509/pkcs7/pkcs12 into cli, cabi and playground ([e128602](https://github.com/cathaysia/crown/commit/e128602123de31ff10585a498feefff9bb3e48b3))
* **ssh:** add a libssh2 crypto backend built on crown ([608c9e8](https://github.com/cathaysia/crown/commit/608c9e8a92110dc1af33dfaf6406a78d571bfbf7))


### Bug Fixes

* **error:** display the message of CryptoError::StrError ([dca8ae6](https://github.com/cathaysia/crown/commit/dca8ae6a43c2eb5ec1c9a2f1594367e33b26eac4))

## [0.28.0](https://github.com/cathaysia/crown/compare/v0.27.0...v0.28.0) (2026-10-03)


### Features

* **sm2:** add sm2 key exchange with confirmation (gb/t 32918.3) ([b1f90f3](https://github.com/cathaysia/crown/commit/b1f90f317ebad1e93afcf5c58246c9ac376acdb9))
* **sm2:** add sm2 public-key encryption (gb/t 32918.4) ([04cdae0](https://github.com/cathaysia/crown/commit/04cdae093cee6615b0363a6f9a0fefb3a977163e))


### Bug Fixes

* **sm2:** gate crypt and kap behind the alloc feature ([0467ab1](https://github.com/cathaysia/crown/commit/0467ab1f17951764fb726126ce63c4c490ed050a))

## [0.27.0](https://github.com/cathaysia/crown/compare/v0.26.6...v0.27.0) (2026-10-01)


### Features

* **aead:** AES-GCM-SIV (RFC 8452) ([bcd3a28](https://github.com/cathaysia/crown/commit/bcd3a289ddbbc956dac9068f88a299497c3bf543))
* **aead:** Ascon-AEAD128 (NIST SP 800-232) ([9f04233](https://github.com/cathaysia/crown/commit/9f04233ec3df2ac08a5cf75637b3de2dcd03683e))
* **aead:** jsasm aesni-sha1 for x86_64 ([16318e6](https://github.com/cathaysia/crown/commit/16318e6cf8f63e0031a29c9eba24356fe1080d00))
* **aead:** jsasm aesni-sha256 AVX stitch for x86_64 ([b2fe7f9](https://github.com/cathaysia/crown/commit/b2fe7f9dc905d1edb048b7265acd2aa779c8de9b))
* **asm:** add aes x86_64 asm ([5c7be4c](https://github.com/cathaysia/crown/commit/5c7be4c7b7f521d4af6c41e4217b71c50271900b))
* **asm:** add aesni-gcm x86_64 asm ([7bba546](https://github.com/cathaysia/crown/commit/7bba546f59de9d154b693d665367e3d3a6f8c577))
* **asm:** add aesni, bsaes and rc4-md5 x86_64 asm ([cb3fe68](https://github.com/cathaysia/crown/commit/cb3fe6878bd60aa359692d22fb06f1225525bf29))
* **asm:** add camellia x86_64 asm ([5e48bbc](https://github.com/cathaysia/crown/commit/5e48bbc7844cca5d9a0a03ccd49ce0d121f61da2))
* **asm:** add chacha20 x86_64 asm ([8da1e50](https://github.com/cathaysia/crown/commit/8da1e50203a94a34e312a11034520a142e47ccb1))
* **asm:** add ghash x86_64 asm ([8e2c27f](https://github.com/cathaysia/crown/commit/8e2c27fd051efe5d1116d3c9402d15910d88bacd))
* **asm:** add keccak1600 x86_64 asm ([5d5eef5](https://github.com/cathaysia/crown/commit/5d5eef5ea1462e0c466092155b0b9b1f69acb750))
* **asm:** add poly1305 x86_64 asm ([e1e497b](https://github.com/cathaysia/crown/commit/e1e497b1caf23e32288da37dd8fdbafc8c52af98))
* **asm:** add sha1 x86_64 asm ([79cccbf](https://github.com/cathaysia/crown/commit/79cccbf941997fd94fa122649d6db3c3d0624722))
* **asm:** add sha256 and sha512 x86_64 asm ([aa67d0c](https://github.com/cathaysia/crown/commit/aa67d0ccb51f590eaecc9b55da24eaaaa9a76be8))
* **asm:** add sm3 x86_64 asm ([1fe7a92](https://github.com/cathaysia/crown/commit/1fe7a9290f1af5a74d7d8889af1b2778d66042df))
* **asm:** add sm4 x86_64 asm ([b933fe7](https://github.com/cathaysia/crown/commit/b933fe77527515c67ca51bd264e2028614df52b8))
* **asm:** add vpaes x86_64 asm ([7399621](https://github.com/cathaysia/crown/commit/739962140f21618a8466eb6e1da8f2476cd6178f))
* **asm:** port and wire gcm_ghash_avx from ghash-x86_64.pl ([22c0065](https://github.com/cathaysia/crown/commit/22c0065b9b473ef59fd2f1dd3a66db5dc18453b2))
* **asm:** port boringssl chacha20_poly1305_x86_64.pl ([5524d61](https://github.com/cathaysia/crown/commit/5524d6143a424d46668ef883b0a486ab329b8b84))
* **asm:** port x25519-x86_64.pl (curve25519 fe51/fe64) ([e0d2f68](https://github.com/cathaysia/crown/commit/e0d2f68f8a3bce50484787b4e1ef1fffca7cd982))
* **asm:** port x86_64-mont.pl and x86_64-mont5.pl (rsa bn) ([dc647bd](https://github.com/cathaysia/crown/commit/dc647bd033883e9f801ef504d0bc106fa123e46f))
* **asm:** wire cpuid asm and OPENSSL_ia32cap_P initialization ([f88ab8c](https://github.com/cathaysia/crown/commit/f88ab8c5c6ff028a344240d68b8ce60384758733))
* **asm:** wire the remaining ported jsasm into production dispatch ([8066638](https://github.com/cathaysia/crown/commit/80666388ef9284b72cdd140a79467b3f6ac6eb70))
* **asm:** wire the remaining translated jsasm into production paths ([683f489](https://github.com/cathaysia/crown/commit/683f4897b7a3fa33cbf830d40b84a4c0748c5f88))
* **bin,cabi,wasm,playground:** expose AES-GCM-SIV, Ascon-AEAD128, AES-SIV ([b4aef3a](https://github.com/cathaysia/crown/commit/b4aef3a216a21172ff3271611718221ce06cc5e3))
* **bin,cabi,wasm,playground:** expose DESX, XTS, KW, FF1 and expand KDF list ([fad85b7](https://github.com/cathaysia/crown/commit/fad85b7ceb21803cf27f1d37f1f18fbba2eccad1))
* **bin,cabi,wasm,playground:** expose md5-sha1, ripemd160, mdc2, whirlpool hashes ([67eec16](https://github.com/cathaysia/crown/commit/67eec16952b74280a26dbd78247c0c5600204e33))
* **bin,cabi,wasm:** add GMAC, full KDF list, sign/kem bindings ([e0dc758](https://github.com/cathaysia/crown/commit/e0dc758cfa8f143f329a51cdcec502686f6676c6))
* **bin:** add Ed25519/Ed448 sign/verify/keygen subcommand ([14ccdf8](https://github.com/cathaysia/crown/commit/14ccdf848deffb77f78ffd3fd244055476e5cffd))
* **bin:** add mac (siphash/kmac/cmac) and otp (hotp/totp) subcommands ([09c1417](https://github.com/cathaysia/crown/commit/09c1417da58672815f78cde9dfa341883f16b7a5))
* **block:** DES-X whitening variant ([828599f](https://github.com/cathaysia/crown/commit/828599f358c755bd897b808a2c2e62c2218f875d))
* **bn:** jsasm gf2m for x86_64 ([4eef704](https://github.com/cathaysia/crown/commit/4eef704b1cee81ad691806b6cc0f373594d2a807))
* **bn:** jsasm rsaz for x86_64 ([1922a62](https://github.com/cathaysia/crown/commit/1922a62a25cf1b484c447fdfae4415efc251e407))
* **bn:** jsasm rsaz-avx2 for x86_64 ([768d73e](https://github.com/cathaysia/crown/commit/768d73e6517dac71a1c49c38bd6d41d44984c4e7))
* **bn:** wire jsasm rsaz helpers with tests ([84b480e](https://github.com/cathaysia/crown/commit/84b480ef84a3c0ecc80b55bcc5421f581ec81933))
* **cabi,wasm:** expose ML-DSA and SLH-DSA sign/verify/keygen ([f56de37](https://github.com/cathaysia/crown/commit/f56de37c402904ad05adbcb723fe11f4c820f1bd))
* **crypto:** add ed25519 sign/verify ([1f36bfe](https://github.com/cathaysia/crown/commit/1f36bfe9668af536049f3fa14ab010d617f6e998))
* **crypto:** add ripemd160, whirlpool, mdc2, md5-sha1, cmac, gmac, kmac and siphash ([0f0ba12](https://github.com/cathaysia/crown/commit/0f0ba125bf6c8197ab62d5d27d81e401b0f505ce))
* **crypto:** add rsa with a minimal bignum layer ([2b90cbe](https://github.com/cathaysia/crown/commit/2b90cbe52de7ba3748bb69cde3ad602fa5179145))
* **crypto:** add xts, aes-siv and the openssl kdf family ([3f56f63](https://github.com/cathaysia/crown/commit/3f56f63927d08c89a02cb38b5c014d121f1d1956))
* **curve448:** implement software X448 and Ed448 over shared GF(2^448-2^224-1) ([a0135b0](https://github.com/cathaysia/crown/commit/a0135b0ac890b94a87ed865720f716bca30aad73))
* **drbg:** HMAC-DRBG and Hash-DRBG per NIST SP 800-90A ([6b86a43](https://github.com/cathaysia/crown/commit/6b86a43fbca9fd3aec731a937958bed9e93d9962))
* **ec:** ecp_nistz256 asm wrappers and tests ([20e235e](https://github.com/cathaysia/crown/commit/20e235e3598fe750a45b5c9dcc91d9a8dff16ff3))
* **ec:** jsasm ecp_nistz256 for x86_64 ([ffc9095](https://github.com/cathaysia/crown/commit/ffc90956c0ab619331d54c62333902722b3a25d0))
* **ed448:** add Ed448ph prehashed signatures (RFC 8032 phflag=1) ([2b0e3a2](https://github.com/cathaysia/crown/commit/2b0e3a22600146ca4c5f91aaef438a02cc824380))
* **envelope,cabi,wasm:** add EvpMac (siphash/kmac/cmac/gmac) ([5073648](https://github.com/cathaysia/crown/commit/507364809f29b63ade618b4b783ad5b430d4d450))
* **hash:** jsasm sha1-mb for x86_64 ([6ace7a0](https://github.com/cathaysia/crown/commit/6ace7a063bcdd4e01e7bd7ead204175ff36788dc))
* **hash:** jsasm sha256-mb for x86_64 ([5bb5afd](https://github.com/cathaysia/crown/commit/5bb5afd7c0cf5b21cc8b8a5bcc373f238ce93bca))
* **hash:** jsasm whirlpool block for x86_64 ([a55eee1](https://github.com/cathaysia/crown/commit/a55eee11dfe2bb4f8f9da7b26318dbed22ce3f41))
* **hash:** wire whirlpool asm block and cross-check tests ([5ef54c0](https://github.com/cathaysia/crown/commit/5ef54c0022749698183f831a6e08a19797ac9517))
* **hkdf:** switch to CoreRead and drop the std dependency ([02f8c0e](https://github.com/cathaysia/crown/commit/02f8c0e605cc727667a5517f34f4e6bef7fb636f))
* **ml_dsa:** port ML-DSA-44/65/87 (FIPS 204) with ACVP golden tests ([8aa4798](https://github.com/cathaysia/crown/commit/8aa47982cbfe7686e5e82f6c444e225df9a578a7))
* **ml_kem:** port ML-KEM-512/768/1024 (FIPS 203) with ACVP golden tests ([3394185](https://github.com/cathaysia/crown/commit/339418588245514f0afd20e55e9c7b355cef90ac))
* **modes:** add FF1 format-preserving encryption (NIST SP 800-38G) ([02e1e0b](https://github.com/cathaysia/crown/commit/02e1e0bf35e57986c9c40c658713a704513f88a3))
* **modes:** AES Key Wrap and Key Wrap with Padding (RFC 3394/5649) ([32f3b6f](https://github.com/cathaysia/crown/commit/32f3b6fc1bc44cc97267aea264c894fff4add383))
* **modes:** CBC-CS3 ciphertext stealing ([3cfcde1](https://github.com/cathaysia/crown/commit/3cfcde1908ce7cc777320a9ba66835404c64d9a2))
* **otp:** HOTP and TOTP per RFC 4226 / RFC 6238 ([979d75d](https://github.com/cathaysia/crown/commit/979d75d31fa8aef9ab54b5168b348aa7f570d2ae))
* **pbes2:** PBES2 password-based encryption (PKCS [#5](https://github.com/cathaysia/crown/issues/5) v2.1) ([b6e0f3a](https://github.com/cathaysia/crown/commit/b6e0f3afca05d01030410abc247111a49bed5418))
* **playground,wasm:** add MAC/KDF/KEM/Tools pages and KDF/OTP wasm bindings ([9978d27](https://github.com/cathaysia/crown/commit/9978d27c314f2eeac1f3b7ee73324adaf894ceef))
* **slh_dsa:** port SLH-DSA (FIPS 205) with ACVP golden tests ([6805711](https://github.com/cathaysia/crown/commit/6805711ea7faccf270df812cd2f332bd4790bf84))
* **x25519:** port X25519 scalar multiplication from curve25519.c ([9ee701c](https://github.com/cathaysia/crown/commit/9ee701ca9d6338f091169d4a04de8714841db0dd))


### Bug Fixes

* **asm:** align aesni-gcm stitch ctx with gcm128_context abi ([40c482b](https://github.com/cathaysia/crown/commit/40c482b8a5d8db732b34611255a06653d3ccc7e9))
* **asm:** feed the aesni-gcm stitch the aes-ni key schedule ([538460a](https://github.com/cathaysia/crown/commit/538460a943fb7916d3b16ae736177adbb021b7ac))
* **asm:** give the aesni-gcm stitch the avx htable so ctx.xi matches ghash ([79284f2](https://github.com/cathaysia/crown/commit/79284f203b618d91929a587ef982acd397383859))
* **asm:** move poly1305 signature and trailing align to match perl output ([32502d4](https://github.com/cathaysia/crown/commit/32502d4f69b580c899026b3434d956012a608fc3))
* **bn,rsa:** correct the knuth division estimate and pss leading-bit check ([d37b2b0](https://github.com/cathaysia/crown/commit/d37b2b081073bb0fab6dc1893e9c6991e80f2a45))
* **ci:** localize sha shortcut labels and use as_chunks ([0396a32](https://github.com/cathaysia/crown/commit/0396a3248cf53561337277c2b7454d1ef3e38788))
* **ci:** no-default-features alloc gates, wasm getrandom, clippy lints ([1307df8](https://github.com/cathaysia/crown/commit/1307df800ce3a51c05f83230e683d7b2e9f36192))
* **crown-jsasm:** make md5 and rc4 asm byte-identical to openssl output ([b4d2a1e](https://github.com/cathaysia/crown/commit/b4d2a1eac985b52c40260c36c05a864ffa3c66b0))
* **hash:** sm3 reports its real 64-byte block size ([4a90da4](https://github.com/cathaysia/crown/commit/4a90da481cbed4e8bc841450010a38ff7457b241))


### Performance Improvements

* bench the new algorithm wave and close pure-software gaps ([#128](https://github.com/cathaysia/crown/issues/128)) ([04b9f99](https://github.com/cathaysia/crown/commit/04b9f9956ba744a3109bfcd366d8e2e1f7c2845c))
* **bn,rsa,modes,kdf:** drop avoidable buffer copies in hot paths ([0a0e2a3](https://github.com/cathaysia/crown/commit/0a0e2a318f247b63a6c07363461671e271a093ae))
* **hkdf:** drop heap allocations on the expand hot path ([6e7a916](https://github.com/cathaysia/crown/commit/6e7a9165f3c9412d5781e1311a47258c7dcb84f6))
* push pure-software critical paths to parity; add cross-implementation benchmark suite ([#127](https://github.com/cathaysia/crown/issues/127)) ([4af23b5](https://github.com/cathaysia/crown/commit/4af23b5d53cd2a99c6c8c614caccac3e3645f1bd))
* **sha256:** improve generic soft path and one-shot sum ([186bd09](https://github.com/cathaysia/crown/commit/186bd0998b2118eeab7208a7b1719836cddb1e59))

## [0.26.6](https://github.com/cathaysia/crown/compare/v0.26.5...v0.26.6) (2026-09-20)


### Performance Improvements

* **crown-jsasm:** trim swc and rquickjs deps to cut cold build time ([3a11264](https://github.com/cathaysia/crown/commit/3a112643cf00e23cef2ec6ac24f7b6633da89702))

## [0.26.5](https://github.com/cathaysia/crown/compare/v0.26.4...v0.26.5) (2026-09-18)


### Performance Improvements

* **crown-jsasm:** replace boa_engine with rquickjs, keep swc bundler ([ba2d247](https://github.com/cathaysia/crown/commit/ba2d2476ee850b5d9cb393a38e93a06ffb2ef708))

## [0.26.4](https://github.com/cathaysia/crown/compare/v0.26.3...v0.26.4) (2026-09-17)


### Bug Fixes

* **crown:** gate imports and modules by feature to eliminate warnings ([8da3e36](https://github.com/cathaysia/crown/commit/8da3e365dbf7d4b57b57743a1d48124278965ffe))
* **crown:** relax PBKDF2/HKDF bounds to MaybeMarshalable ([82fcb7f](https://github.com/cathaysia/crown/commit/82fcb7f46e7aac2f21a68c0ab0f26f5c0a2fa321))

## [0.26.3](https://github.com/cathaysia/crown/compare/v0.26.2...v0.26.3) (2026-08-03)


### Bug Fixes

* timeout in Multi2 from unbound rounds by capping at 256 ([002f4f6](https://github.com/cathaysia/crown/commit/002f4f6897c43902b937b548552b7f577c7b5258))

## [0.26.2](https://github.com/cathaysia/crown/compare/v0.26.1...v0.26.2) (2026-08-03)


### Bug Fixes

* attempt to subtract with overflow in RC2 key expansion when t1 &gt;= 1024 ([3c3787e](https://github.com/cathaysia/crown/commit/3c3787ec34c4fd49e598689edb02935992515064))

## [0.26.1](https://github.com/cathaysia/crown/compare/v0.26.0...v0.26.1) (2026-08-03)


### Bug Fixes

* **crypto:** fix fuzzer crashes on invalid key lengths and IVs ([9888ea3](https://github.com/cathaysia/crown/commit/9888ea339fb4af4f3d45327bff28c6f3e476bf8e))

## [0.26.0](https://github.com/cathaysia/crown/compare/v0.25.0...v0.26.0) (2026-07-29)


### Features

* **crown:** expose blake2s192 ([a2823d7](https://github.com/cathaysia/crown/commit/a2823d7456623fa09ad4892c96463c2565d9f186))
* **playground:** add EAX cipher options ([88790ba](https://github.com/cathaysia/crown/commit/88790ba8d4e5fc584baa8462f5708b368e4d3704))

## [0.25.0](https://github.com/cathaysia/crown/compare/v0.24.1...v0.25.0) (2026-07-20)


### Features

* **aead:** add EAX mode support ([1fba60e](https://github.com/cathaysia/crown/commit/1fba60e3a1a76804cfb455558995d84398a10d2e))

## [0.24.1](https://github.com/cathaysia/crown/compare/v0.24.0...v0.24.1) (2026-06-18)


### Bug Fixes

* fix ccm and sha3 ([b1b53ce](https://github.com/cathaysia/crown/commit/b1b53ce9064f85b2e9b206f9571333be8a0ac05c))

## [0.24.0](https://github.com/cathaysia/crown/compare/v0.23.0...v0.24.0) (2026-06-18)


### Features

* **crown:** add ccm aead mode ([d5ae6e5](https://github.com/cathaysia/crown/commit/d5ae6e537b86a955a6c4fdbd15dd97fee851ecdf))
* **crown:** expose ccm wrappers ([16fee32](https://github.com/cathaysia/crown/commit/16fee329bbc600fba3a108ec3ffda4fa6bace54f))

## [0.23.0](https://github.com/cathaysia/crown/compare/v0.22.0...v0.23.0) (2026-06-18)


### Features

* **block:** add ARIA cipher support ([7605777](https://github.com/cathaysia/crown/commit/760577710e709e26f3c2fe6a3c2ce579d4149534))


### Bug Fixes

* **crown:** fix build with --no-default-feature ([44c00c9](https://github.com/cathaysia/crown/commit/44c00c925368c9f6ca213847c36ee38d7822d780))

## [0.22.0](https://github.com/cathaysia/crown/compare/v0.21.0...v0.22.0) (2026-06-15)


### Features

* bump rust to 1.92.0 ([b5622e8](https://github.com/cathaysia/crown/commit/b5622e8d137249446f1e6eebbe9dd82c71e1e6b2))

## [0.21.0](https://github.com/cathaysia/crown/compare/v0.20.0...v0.21.0) (2026-06-12)


### Features

* using oidc publish ([f592927](https://github.com/cathaysia/crown/commit/f592927b6cf88be6a8ac06cb9fe5e68fcc433f54))

## [0.20.0](https://github.com/cathaysia/crown/compare/v0.19.0...v0.20.0) (2026-06-04)


### Features

* **wasm:** add jsr.json for crown-wasm and sync version in release-please ([9817533](https://github.com/cathaysia/crown/commit/98175336540c9ca9e5e7b202998e0fc028207f02))

## [0.19.0](https://github.com/cathaysia/crown/compare/v0.18.0...v0.19.0) (2026-05-14)


### Features

* **bin:** synchronize crown-bin with newly added algorithms from crown ([692969f](https://github.com/cathaysia/crown/commit/692969f4c160b890f435b19d60900b0d582cf99d))
* **block:** impl Khazad block crypto ([8fc4cb4](https://github.com/cathaysia/crown/commit/8fc4cb4d8cf347bff3d28552a83c765e8851e89f))
* **block:** implement SAFER block cipher ([f47cb41](https://github.com/cathaysia/crown/commit/f47cb41243e52d358ce534560c8d7f66a9723841))
* **block:** implement Serpent block cipher ([759525c](https://github.com/cathaysia/crown/commit/759525c61d452cd2fbffe4995e4ecdd223a43059))
* **cabi:** synchronize C ABI with newly added algorithms and EVP changes ([6aeac5e](https://github.com/cathaysia/crown/commit/6aeac5ec2fc65402c86ff60804887b9583e5d42d))
* **envelope:** add SAFER to EvpBlockCipher ([af3653a](https://github.com/cathaysia/crown/commit/af3653a427d50ade93770f52617646d162e2e4c0))
* **envelope:** integrate Khazad and Serpent into EvpBlockCipher ([f985de5](https://github.com/cathaysia/crown/commit/f985de5e8f1ad9adf9b3beb7c78dfe559aafb3c8))
* **playground:** synchronize playground UI with newly added algorithms ([b0b6ed1](https://github.com/cathaysia/crown/commit/b0b6ed10d34e4ca88dd06c255d0aed06db0d07d0))
* **stream:** implement Rabbit stream cipher ([06c79d7](https://github.com/cathaysia/crown/commit/06c79d70bb37e280a9416d78302656ae5a6aac8b))
* **stream:** implement SOBER-128 stream cipher and integrate into EVP ([291097a](https://github.com/cathaysia/crown/commit/291097acb2fa8e15f3d3dfb716b7a5640490543a))
* **stream:** implement SOSEMANUK stream cipher ([5ea460d](https://github.com/cathaysia/crown/commit/5ea460d731a127acad1364c17790eb1465c2d139))
* **wasm:** synchronize WASM interface with newly added algorithms and fix SAFER no-std build ([d992de5](https://github.com/cathaysia/crown/commit/d992de5ed798e2bc70b9ceacf0b736640065ae89))

## [0.18.0](https://github.com/cathaysia/crown/compare/v0.17.0...v0.18.0) (2026-05-14)


### Features

* **block:** implement MULTI2 block cipher ([4ff7e92](https://github.com/cathaysia/crown/commit/4ff7e9287b040ff5c2f7b6389231cb0c87e46004))
* **block:** implement Noekeon block cipher ([d009fbe](https://github.com/cathaysia/crown/commit/d009fbe7df91577d4ebfda96a5d95a6792423d2d))
* **crown:** bump rand to 0.10 ([8432f29](https://github.com/cathaysia/crown/commit/8432f297ec08144172a72ef4d35d13672c82c9ca))
* **jsasm:** bump swc ([9dae912](https://github.com/cathaysia/crown/commit/9dae912552d7d5ad3a6ac0cf1918a3f06efd0ced))
* **jsasm:** remove useless deps ([8374d1e](https://github.com/cathaysia/crown/commit/8374d1ea5f4cc2ea903a563612fafa1145ca0b8e))

## [0.17.0](https://github.com/cathaysia/crown/compare/v0.16.0...v0.17.0) (2026-05-14)


### Features

* **crown-derive:** remove useless deps ([e06c635](https://github.com/cathaysia/crown/commit/e06c63550da7896bdc4f283e9e24b36e9964af4b))

## [0.16.0](https://github.com/cathaysia/crown/compare/v0.15.0...v0.16.0) (2026-05-14)


### Features

* **crown:** impl Marshalable for blake2s ([22f8b60](https://github.com/cathaysia/crown/commit/22f8b603cdaeb22bc43aecdfc90290be39b680f1))
* remove thiserror dependency and manually implement error traits ([da5b816](https://github.com/cathaysia/crown/commit/da5b816c167af9c3647ced9f5048d7d9e85a5990))
* update block-padding to 0.4.2 ([0b584e4](https://github.com/cathaysia/crown/commit/0b584e4bd4d1c84273ace339f5d592998fad8881))

## [0.15.0](https://github.com/cathaysia/crown/compare/v0.14.0...v0.15.0) (2026-05-13)


### Features

* **core:** make crown-derive optional by introducing marshal feature ([d928ee0](https://github.com/cathaysia/crown/commit/d928ee04a37e39d069d3d30748564dc7a2004ad5))
* **depbot:** add npm auto-upgrade ([fee51fc](https://github.com/cathaysia/crown/commit/fee51fce53a17821989b556f89d8d82aace6117f))


### Bug Fixes

* **core:** fix regression in sha3 macro and clean up warnings ([9ab04ba](https://github.com/cathaysia/crown/commit/9ab04ba5d20efbd681ddb46a485e010cc819fde1))

## [0.14.0](https://github.com/cathaysia/crown/compare/v0.13.0...v0.14.0) (2026-04-28)


### Features

* **crown:** add password feature ([ae6df55](https://github.com/cathaysia/crown/commit/ae6df559ad67175eca519836f7b751fc88962171))

## [0.13.0](https://github.com/cathaysia/crown/compare/v0.12.0...v0.13.0) (2026-03-17)


### Features

* **build-cross:** add more targets ([7426394](https://github.com/cathaysia/crown/commit/7426394f31b455fc56935f6586900e8dc9cb2ccb))
* **playground:** using debouce when calc hash ([0c33f9f](https://github.com/cathaysia/crown/commit/0c33f9f8a09f56aaa76628dd93a622fba3c6923f))


### Bug Fixes

* **playground:** fix build problem ([845adaa](https://github.com/cathaysia/crown/commit/845adaa5d3f58c6666b54801fad952671f73ecdc))

## [0.12.0](https://github.com/cathaysia/crown/compare/v0.11.1...v0.12.0) (2025-12-18)


### Features

* **crown:** make crown-jsasm as a optional dep ([75c1ded](https://github.com/cathaysia/crown/commit/75c1ded66e4437d03b5e98f0d8d904f013f8a072))

## [0.11.1](https://github.com/cathaysia/crown/compare/v0.11.0...v0.11.1) (2025-12-04)


### Bug Fixes

* fix cross compile ([431686f](https://github.com/cathaysia/crown/commit/431686f4afcec02d57cebc2db3e742865aa881a2))

## [0.11.0](https://github.com/cathaysia/crown/compare/v0.10.0...v0.11.0) (2025-12-04)


### Features

* remove rand ([e62c49d](https://github.com/cathaysia/crown/commit/e62c49d0e4b183bf9f2c9154868386799b2e9fee))

## [0.10.0](https://github.com/cathaysia/crown/compare/v0.9.1...v0.10.0) (2025-11-25)


### Features

* add cpuid ([5750534](https://github.com/cathaysia/crown/commit/5750534a19074baba956a3f458a9d9887c9b5269))
* add jsasm ([947e47c](https://github.com/cathaysia/crown/commit/947e47ce7016968da53acae414919c76d8c6e108))
* allow import ([947e47c](https://github.com/cathaysia/crown/commit/947e47ce7016968da53acae414919c76d8c6e108))
* **asm:** add rc4 x86_64 asm ([f706010](https://github.com/cathaysia/crown/commit/f7060104c912f4d07c80f28146854f7caeca3df6))
* **crown-bin:** add jsasm ([2ce281d](https://github.com/cathaysia/crown/commit/2ce281d8cfba7d69e9f0549f9af648851f66f025))
* **jsasm:** add typescript support ([7e9dd89](https://github.com/cathaysia/crown/commit/7e9dd89cff082cbe9ecba0852059117588405a2e))
* **jsasm:** add x86_64-xlate ([3a4e18e](https://github.com/cathaysia/crown/commit/3a4e18ecad15ce4517d84142cd7708d69f3532d0))
* **playground:** fix for phone ([ea6687c](https://github.com/cathaysia/crown/commit/ea6687c40ecaaa81d93ec4cf1cb401888fd21d6f))
* **rc4:** add rc4 asm support ([14025d2](https://github.com/cathaysia/crown/commit/14025d2e4fc755932fd13ea113bdc9311da750a1))
* **rust:** bumpd rust to 1.90.0 ([57ff012](https://github.com/cathaysia/crown/commit/57ff0128a389a75754e62f40daca7215bc478bcc))


### Bug Fixes

* comment out asm ([e2007f8](https://github.com/cathaysia/crown/commit/e2007f8489b78b31c4193553e2255bcb134b1f33))
* rename crown_cabi to crown-cabi ([38c181d](https://github.com/cathaysia/crown/commit/38c181d5137087f0820da8169a711adafbe53297))

## [0.9.1](https://github.com/cathaysia/crown/compare/v0.9.0...v0.9.1) (2025-11-01)


### Bug Fixes

* **build:** add Cargo.lock ([a83d972](https://github.com/cathaysia/crown/commit/a83d9727721d1d87ea0e43ba86b957bc89a4ec0f))
* **crown-bin:** fix size parser ([9f710d5](https://github.com/cathaysia/crown/commit/9f710d53b0e960a5881de92e6f6127d47e163642))
* **jsasm:** fix jsasm ([f842a96](https://github.com/cathaysia/crown/commit/f842a963a57612c73d39545827c4c94040ddbc4c))
* **wasm:** fix build for wasm ([a3563a6](https://github.com/cathaysia/crown/commit/a3563a6a78c73c62fd62dd3dd869ee8538c39bea))

## [0.9.0](https://github.com/cathaysia/crown/compare/v0.8.0...v0.9.0) (2025-10-18)


### Features

* **crown:** add anbuis ([177297f](https://github.com/cathaysia/crown/commit/177297ffb5c20fb17e26bd6991f8013a49bce75d))
* **playground:** add title ([d8e2f16](https://github.com/cathaysia/crown/commit/d8e2f1656ee17687465e11a8e336c84a1a85e8a3))
* **playground:** allow encrypt file ([1741bad](https://github.com/cathaysia/crown/commit/1741badb3f1b3da2b7033100ac36a070bdddd382))
* **playground:** allow encrypt file ([a8a47bf](https://github.com/cathaysia/crown/commit/a8a47bfdb2eba2f0531a881415270d4e47b12680))
* **playground:** allow select file ([b0b148f](https://github.com/cathaysia/crown/commit/b0b148fbfa88d6809330025ef13a563dd57c92c9))
* **playground:** better sidebar ([65fca8e](https://github.com/cathaysia/crown/commit/65fca8e85d079a1b602d4a99306827ef81450e4a))
* **playground:** store state in queryparams ([a1de16c](https://github.com/cathaysia/crown/commit/a1de16cab85522b86e6c97c47dbb11c1748facc9))


### Bug Fixes

* **playground:** fix wasm init ([97939bb](https://github.com/cathaysia/crown/commit/97939bb7e8c25d7ea4731bea015f85c7b37adb5a))

## [0.8.0](https://github.com/cathaysia/crown/compare/v0.7.0...v0.8.0) (2025-10-17)


### Features

* **playground:** add playground ([8795449](https://github.com/cathaysia/crown/commit/87954497831df63aae72ff8a5348c0b60edbb0f1))
* **playground:** export more hash function ([0172c19](https://github.com/cathaysia/crown/commit/0172c19563bf714866c5e0ddcce1d87358aecc07))
* **wasm:** add crown-wasm ([f88b00c](https://github.com/cathaysia/crown/commit/f88b00c96b68f9114f1d1faeb507fd17bcab9378))


### Bug Fixes

* **crown-bin:** fix read from stdin ([99960bd](https://github.com/cathaysia/crown/commit/99960bdd1b65da2eccfb92a786348d056d3a08d5))

## [0.7.0](https://github.com/cathaysia/crown/compare/v0.6.0...v0.7.0) (2025-10-16)


### Features

* **cli:** add more block cipher ([c7561db](https://github.com/cathaysia/crown/commit/c7561dbdb80177a89e7ba41c1851eff815e18cd1))

## [0.6.0](https://github.com/cathaysia/crown/compare/v0.5.0...v0.6.0) (2025-10-16)


### Features

* **block:** add kseed ([05a6423](https://github.com/cathaysia/crown/commit/05a642351582abbd58be59c879a4dac28793dbdb))

## [0.5.0](https://github.com/cathaysia/crown/compare/v0.4.0...v0.5.0) (2025-10-15)


### Features

* **block:** add kasumi ([4761bf9](https://github.com/cathaysia/crown/commit/4761bf9e88b49ac3f83233495441ba332e9919be))

## [0.4.0](https://github.com/cathaysia/crown/compare/v0.3.1...v0.4.0) (2025-10-14)


### Features

* adjust API interface ([8d8e110](https://github.com/cathaysia/crown/commit/8d8e110db12cf86e5c4bbbf75e8ddc9fbb8d0ad6))
* **aead:** better aead interface ([a870a17](https://github.com/cathaysia/crown/commit/a870a1775acdc865bab2a0eff604f596c8b8909b))
* **gcm:** refactor gcm ([dbab201](https://github.com/cathaysia/crown/commit/dbab201a0f596b6c7d73a562072cd975e3042ba7))

## [0.3.1](https://github.com/cathaysia/crown/compare/v0.3.0...v0.3.1) (2025-10-14)


### Bug Fixes

* **cargo:** fix cargo manifest ([bb29271](https://github.com/cathaysia/crown/commit/bb29271363b5a72d9cc420c1fbaf3ecf1664750a))

## [0.3.0](https://github.com/cathaysia/crown/compare/v0.2.6...v0.3.0) (2025-10-13)


### Features

* **crown:** don't expose utils and rand function ([1f1f93b](https://github.com/cathaysia/crown/commit/1f1f93b6174e32f2197f8188c6bf13080d0e8eb4))

## [0.2.6](https://github.com/cathaysia/crown/compare/v0.2.5...v0.2.6) (2025-10-13)


### Bug Fixes

* **build.rs:** fix feature detect ([e289af0](https://github.com/cathaysia/crown/commit/e289af03b9b4d52c626f66b7d31492e79969d03b))
* **random:** fix ub ([b92c7ec](https://github.com/cathaysia/crown/commit/b92c7ec3ff8bb4818716884fc154a8fad40bde68))

## [0.2.5](https://github.com/cathaysia/crown/compare/v0.2.4...v0.2.5) (2025-10-12)


### Bug Fixes

* **crown-bin:** fix pkgname ([9433021](https://github.com/cathaysia/crown/commit/94330219de528f2fd821f06b71aa84d481d24596))

## [0.2.4](https://github.com/cathaysia/crown/compare/v0.2.3...v0.2.4) (2025-10-12)


### Bug Fixes

* **ci:** fix create-please ([cb3db23](https://github.com/cathaysia/crown/commit/cb3db23d60631cfec0786601f1c62826b666b7b4))

## [0.2.3](https://github.com/cathaysia/crown/compare/v0.2.2...v0.2.3) (2025-10-12)


### Bug Fixes

* **ci:** fix create-release ([9b3a29a](https://github.com/cathaysia/crown/commit/9b3a29a44a15e236e5cd9f11175420cd5eeaf8d7))

## [0.2.2](https://github.com/cathaysia/crown/compare/v0.2.1...v0.2.2) (2025-10-12)


### Bug Fixes

* **crown-bin:** add metadata ([a2636b2](https://github.com/cathaysia/crown/commit/a2636b27724f0c4f840bdf34bfe0c8969ecdef57))

## [0.2.1](https://github.com/cathaysia/crown/compare/v0.2.0...v0.2.1) (2025-10-12)


### Bug Fixes

* **release-please:** fix crown version ([cf381a1](https://github.com/cathaysia/crown/commit/cf381a10f670a445d803708e1608a4b8c8b426b7))

## [0.2.0](https://github.com/cathaysia/crown/compare/v0.1.0...v0.2.0) (2025-10-10)


### Features

* add aeadcipher ([1ca9722](https://github.com/cathaysia/crown/commit/1ca9722e19c28bc8863078b3ec87412481d21d89))
* add aes ([262ce05](https://github.com/cathaysia/crown/commit/262ce05cbd7491c862fcba91c8bc76714f5892ba))
* add aes cbc mode ([e30c662](https://github.com/cathaysia/crown/commit/e30c6626507720e2170aacafd290dd733c47665b))
* add argon ([050cd67](https://github.com/cathaysia/crown/commit/050cd67900f3d27a798e9a2f6ee4126c7b7bc48f))
* add asm feature ([e915f81](https://github.com/cathaysia/crown/commit/e915f813856662323fb9f05796f912d8cc9b745b))
* add bcrypt ([5cfbc29](https://github.com/cathaysia/crown/commit/5cfbc292b9c5d2ac11e982bae617fd78e22aa837))
* add blake2b ([1c38650](https://github.com/cathaysia/crown/commit/1c38650aba99d6e2eda5c0c228156aedb15468b9))
* add blake2b ([5641338](https://github.com/cathaysia/crown/commit/5641338c676e2cabc0c850933abadc03b6f240b9))
* add blowfish ([cf692c8](https://github.com/cathaysia/crown/commit/cf692c8aea4f174c3010448a15c1b2ff84b42265))
* add blowfish ([9dbed71](https://github.com/cathaysia/crown/commit/9dbed71ab643f7246440c8bf17c85967184b814c))
* add camellia ([728d06a](https://github.com/cathaysia/crown/commit/728d06a3799207dccd881fbd25e2f9c34028aaf1))
* add cast5 ([cd35bd6](https://github.com/cathaysia/crown/commit/cd35bd63e17b76a60311057c14127b0aea0ad3db))
* add cfb mode ([09a4961](https://github.com/cathaysia/crown/commit/09a4961ea9ebc15f1a4a278e0ddc1ba527377c00))
* add chacha20 ([7d33ddb](https://github.com/cathaysia/crown/commit/7d33ddbb2fa11e755ab380762bac6f27fbabd628))
* add chacha20ploy1305 ([bf55de0](https://github.com/cathaysia/crown/commit/bf55de05fff336764aa0bbae99d36ab2a90c0b9d))
* add cipher traits ([ce3c4c4](https://github.com/cathaysia/crown/commit/ce3c4c434a35cfd18122d988a0d1db2708a2999f))
* add cuda ([5762ede](https://github.com/cathaysia/crown/commit/5762ede268d12bb80b31b00c68772f8f7580c299))
* add des ([53c1b6b](https://github.com/cathaysia/crown/commit/53c1b6b4a1540ae86ce2c28133314c47a2d390c1))
* add drbg ([d1f4c9b](https://github.com/cathaysia/crown/commit/d1f4c9bb8869250a7fee1eac07c7cc786e518e1a))
* add EvpStreamCipher ([101c4d8](https://github.com/cathaysia/crown/commit/101c4d8f2062518b67993fa91521f173248ecae2))
* add gcm ([bcd0821](https://github.com/cathaysia/crown/commit/bcd08212fb3cf0ae40b0d4b85a4584b465fb3146))
* add hkdf ([f3d0cc9](https://github.com/cathaysia/crown/commit/f3d0cc9ec999a1eac3ada268d212a87a7308e910))
* add hmac ([f6bf8ba](https://github.com/cathaysia/crown/commit/f6bf8ba5c74834fedf3ff240b8ebe0f52902cb84))
* add idea ([e4aab30](https://github.com/cathaysia/crown/commit/e4aab30284a1bcb9ec8288c2ebb0c3ca5d39cba6))
* add md2 ([81fa1be](https://github.com/cathaysia/crown/commit/81fa1beea11126410d29bb41d689a0ed03054205))
* add md4 ([5c31c79](https://github.com/cathaysia/crown/commit/5c31c799fac8831d73e1924b58f9ccfa57d33cba))
* add md5 ([7cd6311](https://github.com/cathaysia/crown/commit/7cd63118e0daae82a13fc79da4e82aa79f20e38e))
* add md5 cuda ([c9852d7](https://github.com/cathaysia/crown/commit/c9852d7cf38f0ed066f233fb38692466f7f59af2))
* add padding, fix cbc mode ([0069054](https://github.com/cathaysia/crown/commit/006905478a99cbe9825fcbfb9b2e10d3b4f81cb1))
* add pbkdf2 ([837c96e](https://github.com/cathaysia/crown/commit/837c96e850483d839c5ca9d6e95ea5d107d1869a))
* add ploy1305 ([e2b397a](https://github.com/cathaysia/crown/commit/e2b397ae23146b56e5a87fc49c093db19d8479bb))
* add rand ([a3f5f90](https://github.com/cathaysia/crown/commit/a3f5f90566f8a1647e7e7bcf1cb570e893f4a54a))
* add rc2 ([1567c2b](https://github.com/cathaysia/crown/commit/1567c2b6535e05170a743fb5a268b1fa0d149a7d))
* add rc4 ([b88562a](https://github.com/cathaysia/crown/commit/b88562a461b97cd59bbabb6c5e0f9f1c1be90371))
* add rc5 ([b61d8d7](https://github.com/cathaysia/crown/commit/b61d8d7c7f712a1f08853e714ef8a5191f01cb54))
* add rc6 ([12b5128](https://github.com/cathaysia/crown/commit/12b5128e0f5f73eb366e919cc31ba7baacac5fc1))
* add sala ([7facf7e](https://github.com/cathaysia/crown/commit/7facf7ebdd5038cbcccacf504cb871a3e1ee5c59))
* add scrypt ([17cd73a](https://github.com/cathaysia/crown/commit/17cd73a908f739d8028750562c97dda324f87eed))
* add sha1 ([bb41a8b](https://github.com/cathaysia/crown/commit/bb41a8ba0e22e240f25b867e3ac14cc0d7587666))
* add sha256 ([2765086](https://github.com/cathaysia/crown/commit/276508625bd0da95fbfc6bc38fd66d7b76cd3c6d))
* add sha256-cuda, refactor md5 ([a1a5963](https://github.com/cathaysia/crown/commit/a1a596338c9579afe3433caf3c68bd1ce696e4d2))
* add sha3 ([d21a0d4](https://github.com/cathaysia/crown/commit/d21a0d42e4e8c487f3b1fb02a43578dba21f200d))
* add sha512 ([90bbf7c](https://github.com/cathaysia/crown/commit/90bbf7cbf25a081534a0c5f301ed515251462baa))
* add tea ([b22b690](https://github.com/cathaysia/crown/commit/b22b6908d1f6415b23e7cbafe500f284335dbb78))
* add xchacha20ploy1305, impl aead for chacha20ploy1305 ([3272fa8](https://github.com/cathaysia/crown/commit/3272fa8e9f4888fac86134f52e6eebc46fd16203))
* add xtea ([9f613e7](https://github.com/cathaysia/crown/commit/9f613e7b417874d6bbd6a2e5880bfd84a594e7aa))
* **aead:** add ocb ([3805a0d](https://github.com/cathaysia/crown/commit/3805a0d9f9b8a386be58092d910946c6436b5f22))
* **aead:** add ocb3 ([ba1f14d](https://github.com/cathaysia/crown/commit/ba1f14d21d9ab01235fc46d7165fe27cfa2dd951))
* **aes:** add aes-ni ([f27e892](https://github.com/cathaysia/crown/commit/f27e892e9031ce2f680da82e9f4f312efc4105c9))
* **aes:** add gcm ([3dd7838](https://github.com/cathaysia/crown/commit/3dd7838043b1c4e54a281fa60b63068e82032d5e))
* **bin:** add gcm ([de7c61a](https://github.com/cathaysia/crown/commit/de7c61ae707c83b6341518281275dfd966e77b99))
* **bin:** add kt binary ([3217dd0](https://github.com/cathaysia/crown/commit/3217dd0f33384eb72139bb887c7f779180c0262b))
* **bin:** add rand subcommand ([c99b4e9](https://github.com/cathaysia/crown/commit/c99b4e93c4764f8ea1498ce41e92e206135305ee))
* **bindings:** add c bindings ([92c3948](https://github.com/cathaysia/crown/commit/92c3948c7efd32a3b28845f62c57c9e51355671c))
* **bindings:** rename c lib to libcrown_c to libcrown ([75ebf7f](https://github.com/cathaysia/crown/commit/75ebf7f5f0bd577be56f35f62696241236467aa3))
* **bin:** keep order of output ([ce2708a](https://github.com/cathaysia/crown/commit/ce2708a968fb7c7305f5bc5c1ea94260fad8b017))
* **blake2b:** add blake2bvariable ([c36cc9c](https://github.com/cathaysia/crown/commit/c36cc9cefbf80f638844dc0ca13c202d04922348))
* **block:** add ofb block mode ([1366ea4](https://github.com/cathaysia/crown/commit/1366ea417afd0ca0ad7e91aa2c5e558bc452f607))
* **block:** add skipjack ([915f21e](https://github.com/cathaysia/crown/commit/915f21e56cfbf63c35539eae38d0e03235d06120))
* **cargo:** mark some feature as experimental ([6281954](https://github.com/cathaysia/crown/commit/62819548980144ab2b691fa378689ad44aeba61f))
* **cipher:** add cbc mode ([afa3240](https://github.com/cathaysia/crown/commit/afa324026a530c25b9acbb842225785ce90f931a))
* **cipher:** add ctr ([a9c82d4](https://github.com/cathaysia/crown/commit/a9c82d4cd03d282428f25ce9699d3782779dc9cb))
* **cipher:** add more padding mode ([c942945](https://github.com/cathaysia/crown/commit/c9429454fba789fdf42fcc7bf397b39c6bb454c3))
* **cipher:** aead append_tag ([bb81915](https://github.com/cathaysia/crown/commit/bb8191554da1a5a274ce903fbc6e1ab8259c4701))
* **cipher:** encrypt inplace ([5f816c6](https://github.com/cathaysia/crown/commit/5f816c6e85cdf0cf1487de23e228ce6048ae3bf5))
* **cipher:** impl ErasedBlockMode, ErasedStreamCipher and ErasedBlockCipher ([63dbc77](https://github.com/cathaysia/crown/commit/63dbc774b253568706772346c12143a9b911c1bf))
* **crown-bin:** remove lock file ([82d025a](https://github.com/cathaysia/crown/commit/82d025a484398831767b1267283ff83d1ad24730))
* **crown:** disable asm by default ([2b5ed2f](https://github.com/cathaysia/crown/commit/2b5ed2f8b183e79617d54eba10b4fc599a67339d))
* **crypto:** add sm4 ([000ab88](https://github.com/cathaysia/crown/commit/000ab88ff10919bf47a17e1ee845fceedc212bab))
* **cuda:** add generic ([7b4f3b3](https://github.com/cathaysia/crown/commit/7b4f3b358b18931689d93658f0a36e9c53a9fe20))
* encrypt and decrypt inplace ([697c44e](https://github.com/cathaysia/crown/commit/697c44eb589ce48a55f360bb71b045e49246f79f))
* **envelope:** impl block mode ([84e7c3a](https://github.com/cathaysia/crown/commit/84e7c3ab7e1b24db94cec178d0e071929dbe0c77))
* **error:** better error message ([b2bf349](https://github.com/cathaysia/crown/commit/b2bf34917ac2a036289d06f8c3ced052b8a9eeed))
* **error:** better error report of invalid key length ([afc8056](https://github.com/cathaysia/crown/commit/afc8056012786a074a0b3def2209954259809dcc))
* **evolop:** add block_mode ([d9c9bfd](https://github.com/cathaysia/crown/commit/d9c9bfd647d8d3b5aa2c15782af4c91392e8fff3))
* **evolope:** split aead newer ([ea08357](https://github.com/cathaysia/crown/commit/ea083577f1ce19c12e2d52e990b43c6e58f02c0a))
* **hash:** add hash trait ([0134048](https://github.com/cathaysia/crown/commit/0134048b17dc490a29f6f3f9636427d085a085c0))
* **hash:** add sm3 ([b644325](https://github.com/cathaysia/crown/commit/b64432524df45959702533c36545461c49b70c01))
* **hash:** nostd ([545702a](https://github.com/cathaysia/crown/commit/545702a0e67dc5ff296728b3896592877cd24881))
* **hash:** type-safe hash trait ([126b6e6](https://github.com/cathaysia/crown/commit/126b6e656572f2ba5e60be1343df15205ec34de4))
* **hmac:** make hmac no_std ([f0ef190](https://github.com/cathaysia/crown/commit/f0ef190319097d570dd8eb43d75dc97fb6ec9f2d))
* impl BLockCipher for Rc6 ([45db4f2](https://github.com/cathaysia/crown/commit/45db4f248936d7650542a1626cbf8edbbbedf8fb))
* **kittycrypto:** remove Cargo.lock from lib ([aadfd57](https://github.com/cathaysia/crown/commit/aadfd57dafd675ff4dc4e1b1956402bfddf78bb8))
* **kt:** add aesgcm ([64f4c10](https://github.com/cathaysia/crown/commit/64f4c101cce00724c2f57acd976f396ecae5a849))
* **kt:** add all stream algorithm ([4ad28c2](https://github.com/cathaysia/crown/commit/4ad28c23fa7670d1dd0538ad8ba28ed90bb383c7))
* **kt:** add blake2b and blake2s ([9d4c944](https://github.com/cathaysia/crown/commit/9d4c9440ade95b66d59887b12d4a6d6f73adf241))
* **kt:** add dd subcomment ([6298f34](https://github.com/cathaysia/crown/commit/6298f3471ce0c453fdafb30387298788d857733a))
* **kt:** add enc and dec ([b0dec12](https://github.com/cathaysia/crown/commit/b0dec12553a6389be84d3eaed4882ae96a3e9f83))
* **kt:** add hmac ([d03f2cf](https://github.com/cathaysia/crown/commit/d03f2cf098d71f3e2a10e98cda3c59b72ccbedcd))
* **kt:** add kdf ([03be541](https://github.com/cathaysia/crown/commit/03be541be706c0e11fdfbfe8fe6e2009ea141ff2))
* **kt:** add padding mode ([704bd6e](https://github.com/cathaysia/crown/commit/704bd6edcc9be4eea5a95603bdeaa914c30bdc89))
* **kt:** add shake ([1c76883](https://github.com/cathaysia/crown/commit/1c76883ed000f89f104871430865f17364e98281))
* **kt:** add stream cipher ([553a6be](https://github.com/cathaysia/crown/commit/553a6beb9c3c498e6fd67c6312959d568b781072))
* **kt:** add xchacha20-poly1305 ([702ac7c](https://github.com/cathaysia/crown/commit/702ac7c9f48e0b746a3dec78362c19fe1d319eed))
* **kt:** behavior more similar to openssl ([b5fabdf](https://github.com/cathaysia/crown/commit/b5fabdfa31ee03e976ec96002d665e39bfbe035a))
* **kt:** enable cuda for multi-file ([1fc3ecb](https://github.com/cathaysia/crown/commit/1fc3ecbfba3aab94433fa45a75c80fbead756600))
* **kt:** read file by mmap ([85bc496](https://github.com/cathaysia/crown/commit/85bc49686c51ddb1a841138144dd5105c7912aba))
* **kt:** refactor code ([2d5c4c5](https://github.com/cathaysia/crown/commit/2d5c4c5a7a51989de77cfc5de76b3dedf9823feb))
* **kt:** remove dd, enhance rand ([420dd0a](https://github.com/cathaysia/crown/commit/420dd0a6152e02ee98bb7f60db80a532d6b081f0))
* **kt:** support HashVariable ([0c2662b](https://github.com/cathaysia/crown/commit/0c2662b4bf55cd237ced64c7789434b6df11e8de))
* make Marshalable no_std ([9f2ee02](https://github.com/cathaysia/crown/commit/9f2ee02b3065d50f4e904f06012136258f1d8a51))
* mark simd as unstable feature ([6aa4b13](https://github.com/cathaysia/crown/commit/6aa4b13106eb261c13d1814105b21eb81ae61917))
* **md5:** add aarch64_asm ([e106010](https://github.com/cathaysia/crown/commit/e106010f4dea5e22efb7700d804ca039efffe934))
* **md5:** add openssl md5 aarch64 asm ([f364119](https://github.com/cathaysia/crown/commit/f36411924ea1c6aa740f31c3650ffa5c30a60f2a))
* **modes:** add ecb modes ([bcaed74](https://github.com/cathaysia/crown/commit/bcaed74dd1eff240d01f64e528a55cc46ea0ac81))
* **ploy1305:** use openssl asm ([3f975d6](https://github.com/cathaysia/crown/commit/3f975d6b8bba77390427455eb9511f8e008f32c0))
* **rc6:** remove rounds params ([9377e68](https://github.com/cathaysia/crown/commit/9377e686e9656fcdd758b3006439c716dfced569))
* reimpl hkdf ([848900e](https://github.com/cathaysia/crown/commit/848900eabef04103b6c7b7d56db6aed2b76c4b7b))
* remove dynamic dispatch ([13baf52](https://github.com/cathaysia/crown/commit/13baf5240e3c26a446d1949facfc39cfbd0cc2d3))
* rename kt to crown-bin ([402b964](https://github.com/cathaysia/crown/commit/402b9641f8a1370ac5b5be4a15ed00fbbf6771b2))
* rename project to crown ([6b7d409](https://github.com/cathaysia/crown/commit/6b7d409b163d61b35d0a2f4875159d2bc3d891aa))
* rename to kittycrypto ([77da07e](https://github.com/cathaysia/crown/commit/77da07e4b989bc9a97334d8a68adaab38c0141d9))
* support nostd ([430ae91](https://github.com/cathaysia/crown/commit/430ae91ba0765840e5f0fb4bb5e5e9819210aa9b))


### Bug Fixes

* **asm:** fix cross compile ([efa2a4e](https://github.com/cathaysia/crown/commit/efa2a4edea396ac7c9bf554cca39cdc8a9b04ce6))
* **cbc:** fix cbc mode ([670c072](https://github.com/cathaysia/crown/commit/670c072cda53eb5873f174291c04b917a781fb54))
* **ctr:** fix ctr implement ([a530670](https://github.com/cathaysia/crown/commit/a5306708a9a50e72cdcf72970b29b7b66fbfa7bd))
* **ctr:** fix ctr mode ([8e09fdf](https://github.com/cathaysia/crown/commit/8e09fdf38c6db45d05f413bc775b846cf5dda607))
* **cuda:** fix cuda problem ([9dd8d23](https://github.com/cathaysia/crown/commit/9dd8d23a6687065c509e19c725e4c2728365c33e))
* fix alloc feature ([e1ec324](https://github.com/cathaysia/crown/commit/e1ec32442eb49791f3246915ab42e9e94076d220))
* fix build problem ([c27afa9](https://github.com/cathaysia/crown/commit/c27afa9d2546d37485652c4538dd9d6e2c5c503c))
* fix build problem ([396dfff](https://github.com/cathaysia/crown/commit/396dfff6852efbdcd8067186333b9eeb5733db3c))
* **md5:** fix cuda-md5 ([c00fa67](https://github.com/cathaysia/crown/commit/c00fa6770ee9e919500c23624de737a1faf70863))
* **message_digest:** fix message_digest ([e104ebf](https://github.com/cathaysia/crown/commit/e104ebfa00a8f12d9bba73e39c3d7db39c66b102))
* **ocb:** rename ocb to ocb3 ([d8fa782](https://github.com/cathaysia/crown/commit/d8fa782ab317885b8304768b604328eb09ab9963))
* **rc6:** fix address unalign problem ([59925e2](https://github.com/cathaysia/crown/commit/59925e222bb097713f9e404d3a23a70fccd33def))
* renme OPENSSL_armcap_P to kittycrypto_armcap_P ([9ff1f32](https://github.com/cathaysia/crown/commit/9ff1f3273d371c95928b610633912cee4fdb35ba))


### Performance Improvements

* add poly1305 and chacha20 openssl asm ([bceafbd](https://github.com/cathaysia/crown/commit/bceafbdcdb992eecf4d51940dbeaba2a06c772e2))
* **chacha20poly1305:** faster add_xor ([8ab3cb9](https://github.com/cathaysia/crown/commit/8ab3cb90518d65ca8624793e583508e32447c91d))
* **md5:** add openssl md5 x86_64 asm ([9a9dee9](https://github.com/cathaysia/crown/commit/9a9dee9042809494223466ddd5f7eade662d6d0f))
* **md5:** reduce copy ([4f435dd](https://github.com/cathaysia/crown/commit/4f435dd14b3fcf65b980380456c9fe2f804c71aa))
