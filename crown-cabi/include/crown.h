#ifndef crown_H
#define crown_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Library version. Matches `crown_version()` ("0.35.0"). // x-release-please-version
 * `CROWN_ABI_VERSION` is the stable C ABI generation returned by
 * `crown_abi_version()`.
 */
#define CROWN_VERSION_MAJOR 0 /* x-release-please-major */
#define CROWN_VERSION_MINOR 35 /* x-release-please-minor */
#define CROWN_VERSION_PATCH 0 /* x-release-please-patch */
#define CROWN_ABI_VERSION 1

/**
 * Thread-local error codes from `crown_last_error_code()`.
 * `0` is success. Negative values are operational failures. Positive values
 * are OpenSSL `X509_V_ERR_*` codes from `crown_certificate_store_verify_ex`.
 */
enum CrownErrorCode {
    CROWN_OK = 0,
    CROWN_ERR_GENERIC = -1,
    CROWN_ERR_NULL = -2,
    CROWN_ERR_INVALID_ARGUMENT = -3,
    CROWN_ERR_BUFFER_TOO_SMALL = -4,
    CROWN_ERR_INVALID_LENGTH = -5,
    CROWN_ERR_INVALID_KEY = -6,
    CROWN_ERR_AUTHENTICATION = -7,
    CROWN_ERR_DECRYPTION = -8,
    CROWN_ERR_UNSUPPORTED = -9,
    CROWN_ERR_RNG = -10,
    CROWN_ERR_PANIC = -11,
    CROWN_ERR_MISMATCH = -12,
    CROWN_ERR_PASSWORD = -13,
    CROWN_ERR_PKI = -14,
    CROWN_ERR_OVERFLOW = -15
};

#define CROWN_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT 2
#define CROWN_X509_V_ERR_UNABLE_TO_GET_CRL 3
#define CROWN_X509_V_ERR_CERT_SIGNATURE_FAILURE 7
#define CROWN_X509_V_ERR_CRL_SIGNATURE_FAILURE 8
#define CROWN_X509_V_ERR_CERT_NOT_YET_VALID 9
#define CROWN_X509_V_ERR_CERT_HAS_EXPIRED 10
#define CROWN_X509_V_ERR_CRL_NOT_YET_VALID 11
#define CROWN_X509_V_ERR_CRL_HAS_EXPIRED 12
#define CROWN_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT 18
#define CROWN_X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN 19
#define CROWN_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY 20
#define CROWN_X509_V_ERR_CERT_REVOKED 23
#define CROWN_X509_V_ERR_PATH_LENGTH_EXCEEDED 25
#define CROWN_X509_V_ERR_INVALID_PURPOSE 26
#define CROWN_X509_V_ERR_CERT_UNTRUSTED 27
#define CROWN_X509_V_ERR_AKID_SKID_MISMATCH 30
#define CROWN_X509_V_ERR_KEYUSAGE_NO_CERTSIGN 32
#define CROWN_X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION 34
#define CROWN_X509_V_ERR_KEYUSAGE_NO_CRL_SIGN 35
#define CROWN_X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION 36
#define CROWN_X509_V_ERR_INVALID_NON_CA 37
#define CROWN_X509_V_ERR_INVALID_POLICY_EXTENSION 42
#define CROWN_X509_V_ERR_NO_EXPLICIT_POLICY 43
#define CROWN_X509_V_ERR_DIFFERENT_CRL_SCOPE 44
#define CROWN_X509_V_ERR_PERMITTED_VIOLATION 47
#define CROWN_X509_V_ERR_EXCLUDED_VIOLATION 48
#define CROWN_X509_V_ERR_SUBTREE_MINMAX 49
#define CROWN_X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE 51
#define CROWN_X509_V_ERR_UNSUPPORTED_NAME_SYNTAX 53
#define CROWN_X509_V_ERR_HOSTNAME_MISMATCH 62
#define CROWN_X509_V_ERR_INVALID_CA 79

uint32_t crown_abi_version(void);

/**
 * Most recent error on this thread. `0` means the last `crown_*` call did not
 * fail. The message is a static NUL-terminated UTF-8 string and is never NULL
 * (empty when there is no error).
 */
int32_t crown_last_error_code(void);
const char *crown_last_error_message(void);
void crown_clear_error(void);


typedef struct AeadCipher AeadCipher;

/**
 * An opaque parsed X.509 attribute certificate (RFC 5755).
 */
typedef struct AttributeCertificate AttributeCertificate;

typedef struct BlockCipher BlockCipher;

/**
 * Opaque big number handle.
 */
typedef struct BnHandle BnHandle;

/**
 * CBC chaining state, in the requested direction.
 */
typedef struct CbcHandle CbcHandle;

/**
 * An opaque parsed X.509 certificate.
 */
typedef struct Certificate Certificate;

/**
 * An opaque trust store for RFC 5280 path validation.
 */
typedef struct CertificateStore CertificateStore;

/**
 * An opaque parsed CMP message (RFC 4210).
 */
typedef struct CmpMessage CmpMessage;

/**
 * An opaque parsed X.509 CRL.
 */
typedef struct Crl Crl;

/**
 * An opaque parsed PKCS#10 certification request.
 */
typedef struct Csr Csr;

/**
 * Opaque EC key handle: always carries the public point, optionally the
 * private scalar.
 */
typedef struct EcKeyHandle EcKeyHandle;

typedef struct Hash Hash;

typedef struct Mac Mac;

/**
 * An opaque parsed PKCS#12 PFX with its bags decrypted.
 */
typedef struct Pkcs12 Pkcs12;

/**
 * An opaque parsed PKCS#7 / CMS object.
 */
typedef struct Pkcs7 Pkcs7;

/**
 * Opaque RSA key handle: the public part is always present, the private
 * part only for keys loaded with `crown_rsa_new_private`.
 */
typedef struct RsaKeyHandle RsaKeyHandle;

typedef struct StreamCipher StreamCipher;

typedef struct Xts Xts;

/**
 * Create an AES-CBC transform. `key` selects the variant (16/24/32 bytes)
 * and `iv` must be 16 bytes. `encrypt` is non-zero for the encryption
 * direction.
 *
 * Returns NULL on failure.
 */
struct CbcHandle *crown_cbc_new_aes(const uint8_t *key,
                                    uintptr_t key_len,
                                    const uint8_t *iv,
                                    uintptr_t iv_len,
                                    int32_t encrypt);

/**
 * Release a CBC transform. NULL is ignored.
 */
void crown_cbc_free(struct CbcHandle *c);

/**
 * Block size of the transform in bytes (16 for AES).
 */
uintptr_t crown_cbc_block_size(const struct CbcHandle *c);

/**
 * Transform `len` bytes in place. `len` must be a non-zero multiple of the
 * block size; the chaining state carries over to the next call.
 *
 * Returns 0 on success, -1 on failure.
 */
int32_t crown_cbc_crypt(struct CbcHandle *c, uint8_t *data, uintptr_t len);

struct AeadCipher *crown_aead_cipher_new_aes_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_aes_ocb3(const uint8_t *key,
                                            uintptr_t key_len,
                                            uintptr_t tag_size,
                                            uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_aes_ccm(const uint8_t *key,
                                           uintptr_t key_len,
                                           uintptr_t tag_size,
                                           uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_aes_eax(const uint8_t *key,
                                           uintptr_t key_len,
                                           uintptr_t tag_size,
                                           uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_aria_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_aria_ocb3(const uint8_t *key,
                                             uintptr_t key_len,
                                             uintptr_t tag_size,
                                             uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_aria_ccm(const uint8_t *key,
                                            uintptr_t key_len,
                                            uintptr_t tag_size,
                                            uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_aria_eax(const uint8_t *key,
                                            uintptr_t key_len,
                                            uintptr_t tag_size,
                                            uintptr_t nonce_size);





















struct AeadCipher *crown_aead_cipher_new_twofish_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_twofish_ocb3(const uint8_t *key,
                                                uintptr_t key_len,
                                                uintptr_t tag_size,
                                                uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_twofish_ccm(const uint8_t *key,
                                               uintptr_t key_len,
                                               uintptr_t tag_size,
                                               uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_twofish_eax(const uint8_t *key,
                                               uintptr_t key_len,
                                               uintptr_t tag_size,
                                               uintptr_t nonce_size);





struct AeadCipher *crown_aead_cipher_new_rc6_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_rc6_ocb3(const uint8_t *key,
                                            uintptr_t key_len,
                                            uintptr_t tag_size,
                                            uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_rc6_ccm(const uint8_t *key,
                                           uintptr_t key_len,
                                           uintptr_t tag_size,
                                           uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_rc6_eax(const uint8_t *key,
                                           uintptr_t key_len,
                                           uintptr_t tag_size,
                                           uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_sm4_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_sm4_ocb3(const uint8_t *key,
                                            uintptr_t key_len,
                                            uintptr_t tag_size,
                                            uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_sm4_ccm(const uint8_t *key,
                                           uintptr_t key_len,
                                           uintptr_t tag_size,
                                           uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_sm4_eax(const uint8_t *key,
                                           uintptr_t key_len,
                                           uintptr_t tag_size,
                                           uintptr_t nonce_size);









struct AeadCipher *crown_aead_cipher_new_kseed_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_kseed_ocb3(const uint8_t *key,
                                              uintptr_t key_len,
                                              uintptr_t tag_size,
                                              uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_kseed_ccm(const uint8_t *key,
                                             uintptr_t key_len,
                                             uintptr_t tag_size,
                                             uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_kseed_eax(const uint8_t *key,
                                             uintptr_t key_len,
                                             uintptr_t tag_size,
                                             uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_anubis_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_anubis_ocb3(const uint8_t *key,
                                               uintptr_t key_len,
                                               uintptr_t tag_size,
                                               uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_anubis_ccm(const uint8_t *key,
                                              uintptr_t key_len,
                                              uintptr_t tag_size,
                                              uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_anubis_eax(const uint8_t *key,
                                              uintptr_t key_len,
                                              uintptr_t tag_size,
                                              uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_noekeon_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_noekeon_ocb3(const uint8_t *key,
                                                uintptr_t key_len,
                                                uintptr_t tag_size,
                                                uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_noekeon_ccm(const uint8_t *key,
                                               uintptr_t key_len,
                                               uintptr_t tag_size,
                                               uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_noekeon_eax(const uint8_t *key,
                                               uintptr_t key_len,
                                               uintptr_t tag_size,
                                               uintptr_t nonce_size);





struct AeadCipher *crown_aead_cipher_new_serpent_gcm(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_serpent_ocb3(const uint8_t *key,
                                                uintptr_t key_len,
                                                uintptr_t tag_size,
                                                uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_serpent_ccm(const uint8_t *key,
                                               uintptr_t key_len,
                                               uintptr_t tag_size,
                                               uintptr_t nonce_size);

struct AeadCipher *crown_aead_cipher_new_serpent_eax(const uint8_t *key,
                                               uintptr_t key_len,
                                               uintptr_t tag_size,
                                               uintptr_t nonce_size);











struct AeadCipher *crown_aead_cipher_new_camellia_gcm(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uintptr_t *rounds);

struct AeadCipher *crown_aead_cipher_new_camellia_ccm(const uint8_t *key,
                                                uintptr_t key_len,
                                                uintptr_t tag_size,
                                                uintptr_t nonce_size,
                                                const uintptr_t *rounds);

struct AeadCipher *crown_aead_cipher_new_camellia_eax(const uint8_t *key,
                                                uintptr_t key_len,
                                                uintptr_t tag_size,
                                                uintptr_t nonce_size,
                                                const uintptr_t *rounds);




struct AeadCipher *crown_aead_cipher_new_chacha20_poly1305(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_xchacha20_poly1305(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_aes_gcm_siv(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_ascon_aead128(const uint8_t *key, uintptr_t key_len);

struct AeadCipher *crown_aead_cipher_new_aes_siv(const uint8_t *key, uintptr_t key_len);

/**
 * Return the required nonce length in bytes, or `0` if `cipher` is null.
 *
 * # Safety
 * `cipher` must be null or a valid pointer returned by `crown_aead_cipher_new_*`.
 */
uintptr_t crown_aead_cipher_nonce_size(const struct AeadCipher *cipher);

/**
 * Return the authentication tag length in bytes, or `0` if `cipher` is null.
 *
 * # Safety
 * `cipher` must be null or a valid pointer returned by `crown_aead_cipher_new_*`.
 */
uintptr_t crown_aead_cipher_tag_size(const struct AeadCipher *cipher);

/**
 * Encrypt `inout` in place and write the detached authentication tag to `tag`.
 *
 * Returns the tag length on success, or `-1` on invalid arguments (leaving
 * `inout` unmodified if `tag` is null or smaller than `crown_aead_cipher_tag_size`).
 *
 * # Safety
 * - `cipher` must be null or a valid `AeadCipher` handle.
 * - `inout` must be valid for `inout_len` writable bytes (or null when `inout_len == 0`).
 * - `nonce` must be valid for `nonce_len` readable bytes.
 * - `aad` must be valid for `aad_len` readable bytes (or null when `aad_len == 0`).
 * - `tag` must be valid for `tag_len` writable bytes and must not overlap `inout`.
 */
int32_t crown_aead_cipher_seal_in_place_separate_tag(const struct AeadCipher *cipher,
                                               uint8_t *inout,
                                               uintptr_t inout_len,
                                               const uint8_t *nonce,
                                               uintptr_t nonce_len,
                                               const uint8_t *aad,
                                               uintptr_t aad_len,
                                               uint8_t *tag,
                                               uintptr_t tag_len);

/**
 * Authenticate and decrypt `inout` in place using the detached `tag`.
 *
 * Returns `0` on success, or `-1` on authentication or argument failure.
 *
 * # Safety
 * - `cipher` must be null or a valid `AeadCipher` handle.
 * - `inout` must be valid for `inout_len` writable bytes (or null when `inout_len == 0`).
 * - `tag` must be valid for `tag_len` readable bytes.
 * - `nonce` must be valid for `nonce_len` readable bytes.
 * - `aad` must be valid for `aad_len` readable bytes (or null when `aad_len == 0`).
 */
int32_t crown_aead_cipher_open_in_place_separate_tag(const struct AeadCipher *cipher,
                                               uint8_t *inout,
                                               uintptr_t inout_len,
                                               const uint8_t *tag,
                                               uintptr_t tag_len,
                                               const uint8_t *nonce,
                                               uintptr_t nonce_len,
                                               const uint8_t *aad,
                                               uintptr_t aad_len);

/**
 * Free an `AeadCipher` handle. Passing null is a no-op.
 *
 * # Safety
 * `cipher` must be null or a pointer returned by `crown_aead_cipher_new_*` that
 * has not already been freed.
 */
void crown_aead_cipher_free(struct AeadCipher *cipher);

struct BlockCipher *crown_block_cipher_new_aes_cbc(const uint8_t *key,
                                             uintptr_t key_len,
                                             const uint8_t *iv,
                                             uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_aria_cbc(const uint8_t *key,
                                              uintptr_t key_len,
                                              const uint8_t *iv,
                                              uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_blowfish_cbc(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_cast5_cbc(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_des_cbc(const uint8_t *key,
                                             uintptr_t key_len,
                                             const uint8_t *iv,
                                             uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_tripledes_cbc(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_tea_cbc(const uint8_t *key,
                                             uintptr_t key_len,
                                             const uint8_t *iv,
                                             uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_twofish_cbc(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_xtea_cbc(const uint8_t *key,
                                              uintptr_t key_len,
                                              const uint8_t *iv,
                                              uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_idea_cbc(const uint8_t *key,
                                              uintptr_t key_len,
                                              const uint8_t *iv,
                                              uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_rc6_cbc(const uint8_t *key,
                                             uintptr_t key_len,
                                             const uint8_t *iv,
                                             uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_sm4_cbc(const uint8_t *key,
                                             uintptr_t key_len,
                                             const uint8_t *iv,
                                             uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_skipjack_cbc(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_kasumi_cbc(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_kseed_cbc(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_anubis_cbc(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_noekeon_cbc(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_khazad_cbc(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_serpent_cbc(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_desx_cbc(const uint8_t *key,
                                              uintptr_t key_len,
                                              const uint8_t *iv,
                                              uintptr_t iv_len);

struct BlockCipher *crown_block_cipher_new_rc2_cbc(const uint8_t *key,
                                             uintptr_t key_len,
                                             const uint8_t *iv,
                                             uintptr_t iv_len,
                                             const uintptr_t *rounds);

struct BlockCipher *crown_block_cipher_new_rc5_cbc(const uint8_t *key,
                                             uintptr_t key_len,
                                             const uint8_t *iv,
                                             uintptr_t iv_len,
                                             const uintptr_t *rounds);

struct BlockCipher *crown_block_cipher_new_camellia_cbc(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len,
                                                  const uintptr_t *rounds);

struct BlockCipher *crown_block_cipher_new_multi2_cbc(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len,
                                                const uintptr_t *rounds);

/**
 * Encrypt `inout[..pos]` in place (with PKCS#7 padding) and write the
 * resulting ciphertext length to `*output_len`.
 *
 * Returns `0` on success, or `-1` on error.
 *
 * # Safety
 * - `cipher` must be null or a uniquely borrowed `BlockCipher` handle.
 * - `inout` must be valid for `inout_len` writable bytes.
 * - `output_len` must be valid for writing a `usize`.
 */
int32_t crown_block_cipher_encrypt(struct BlockCipher *cipher,
                             uint8_t *inout,
                             uintptr_t inout_len,
                             uintptr_t pos,
                             uintptr_t *output_len);

/**
 * Decrypt `inout` in place (stripping PKCS#7 padding) and write the
 * plaintext length to `*output_len`.
 *
 * Returns `0` on success, or `-1` on error.
 *
 * # Safety
 * - `cipher` must be null or a uniquely borrowed `BlockCipher` handle.
 * - `inout` must be valid for `inout_len` writable bytes.
 * - `output_len` must be valid for writing a `usize`.
 */
int32_t crown_block_cipher_decrypt(struct BlockCipher *cipher,
                             uint8_t *inout,
                             uintptr_t inout_len,
                             uintptr_t *output_len);

/**
 * Free a `BlockCipher` handle. Passing null is a no-op.
 *
 * # Safety
 * `cipher` must be null or a pointer returned by `crown_block_cipher_new_*`
 * that has not already been freed.
 */
void crown_block_cipher_free(struct BlockCipher *cipher);

struct Hash *crown_hash_new_md2(void);

struct Hash *crown_hash_new_md2_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_md4(void);

struct Hash *crown_hash_new_md4_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_md5(void);

struct Hash *crown_hash_new_md5_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha1(void);

struct Hash *crown_hash_new_sha1_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha224(void);

struct Hash *crown_hash_new_sha224_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha256(void);

struct Hash *crown_hash_new_sha256_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha384(void);

struct Hash *crown_hash_new_sha384_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha512(void);

struct Hash *crown_hash_new_sha512_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha512_224(void);

struct Hash *crown_hash_new_sha512_224_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha512_256(void);

struct Hash *crown_hash_new_sha512_256_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha3_224(void);

struct Hash *crown_hash_new_sha3_224_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha3_256(void);

struct Hash *crown_hash_new_sha3_256_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha3_384(void);

struct Hash *crown_hash_new_sha3_384_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sha3_512(void);

struct Hash *crown_hash_new_sha3_512_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_sm3(void);

struct Hash *crown_hash_new_sm3_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_md5_sha1(void);

struct Hash *crown_hash_new_md5_sha1_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_ripemd160(void);

struct Hash *crown_hash_new_ripemd160_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_mdc2(void);

struct Hash *crown_hash_new_mdc2_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_whirlpool(void);

struct Hash *crown_hash_new_whirlpool_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_shake128(void);

struct Hash *crown_hash_new_shake128_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_shake256(void);

struct Hash *crown_hash_new_shake256_hmac(const uint8_t *key, uintptr_t key_len);

struct Hash *crown_hash_new_blake2s(const uint8_t *key, uintptr_t key_len, uintptr_t output_len);

struct Hash *crown_hash_new_blake2b(const uint8_t *key, uintptr_t key_len, uintptr_t output_len);

/**
 * Absorb `data[..len]` into the running hash or XOF state.
 *
 * Returns the number of bytes absorbed on success, or `-1` on error
 * (including null `hash`, `(NULL, len > 0)`, `len > i32::MAX`, or writing
 * to an XOF that has already entered its squeezing phase).
 *
 * # Safety
 * - `hash` must be null or a uniquely borrowed `Hash` handle.
 * - `data` must be valid for `len` readable bytes (or null when `len == 0`).
 */
int32_t crown_hash_write(struct Hash *hash, const uint8_t *data, uintptr_t len);

/**
 * Flush the hash writer (no-op for valid handles). Returns `0` on success
 * or `-1` if `hash` is null.
 *
 * # Safety
 * `hash` must be null or a uniquely borrowed `Hash` handle.
 */
int32_t crown_hash_flush(struct Hash *hash);

/**
 * Read digest bytes (or squeeze XOF bytes) into `buf[..len]`.
 *
 * Returns the number of bytes written on success, or `-1` on error
 * (including null `hash`, `(NULL, len > 0)`, or `len > i32::MAX`).
 *
 * # Safety
 * - `hash` must be null or a uniquely borrowed `Hash` handle.
 * - `buf` must be valid for `len` writable bytes (or null when `len == 0`).
 */
int32_t crown_hash_read(struct Hash *hash, uint8_t *buf, uintptr_t len);

/**
 * Compute the current digest into `output[..output_len]`.
 *
 * Returns the digest length in bytes on success, or `-1` on error.
 *
 * # Safety
 * - `hash` must be null or a uniquely borrowed `Hash` handle.
 * - `output` must be valid for `output_len` writable bytes.
 */
int32_t crown_hash_sum(struct Hash *hash, uint8_t *output, uintptr_t output_len);

/**
 * Reset the hash or XOF state to its initial state. Passing null is a no-op.
 *
 * # Safety
 * `hash` must be null or a uniquely borrowed `Hash` handle.
 */
void crown_hash_reset(struct Hash *hash);

/**
 * Return the digest output size in bytes, or `0` if `hash` is null.
 *
 * # Safety
 * `hash` must be null or a valid `Hash` handle.
 */
uintptr_t crown_hash_size(const struct Hash *hash);

/**
 * Return the hash internal block size in bytes, or `0` if `hash` is null.
 *
 * # Safety
 * `hash` must be null or a valid `Hash` handle.
 */
uintptr_t crown_hash_block_size(const struct Hash *hash);

/**
 * Free a `Hash` handle. Passing null is a no-op.
 *
 * # Safety
 * `hash` must be null or a pointer returned by `crown_hash_new_*` that has not
 * already been freed.
 */
void crown_hash_free(struct Hash *hash);

/**
 * ML-KEM key generation from a 64-byte seed (`variant`: 512, 768, or 1024).
 *
 * `public_len` and `private_len` are input-output capacity parameters:
 * - Returns `-1` if `public_len` or `private_len` is null, or on invalid input.
 * - Returns `-2` if `public` or `private` is null or either capacity is too
 *   small, writing both required lengths to `*public_len` and `*private_len`
 *   without writing to either output buffer.
 * - Returns `0` on success, writing the keys and exact byte lengths.
 *
 * # Safety
 * - `seed` must be valid for `seed_len` readable bytes.
 * - `public_len` and `private_len` must be valid for reading and writing `usize`.
 * - When non-null, `public` and `private` must be valid for writing at least
 *   `*public_len` and `*private_len` bytes respectively.
 */
int32_t crown_ml_kem_keygen(uint32_t variant,
                      const uint8_t *seed,
                      uintptr_t seed_len,
                      uint8_t *public_,
                      uintptr_t *public_len,
                      uint8_t *private_,
                      uintptr_t *private_len);

/**
 * Deterministic ML-KEM encapsulation from a 32-byte `message` (`variant`: 512, 768, or 1024).
 *
 * `ciphertext_len` is an input-output capacity parameter:
 * - Returns `-1` if `ciphertext_len` is null or any input is invalid.
 * - Returns `-2` if `ciphertext` or `shared` is null or `*ciphertext_len` is
 *   too small, writing the required ciphertext length to `*ciphertext_len`
 *   without writing to `ciphertext` or `shared`.
 * - Returns `0` on success, writing the ciphertext, exact ciphertext length,
 *   and 32-byte shared secret to `shared`.
 *
 * # Safety
 * - `public` and `message` must be valid for `public_len` and `message_len` readable bytes.
 * - `ciphertext_len` must be valid for reading and writing `usize`.
 * - When non-null, `ciphertext` must be valid for writing at least `*ciphertext_len` bytes.
 * - When non-null, `shared` must be valid for writing 32 bytes.
 */
int32_t crown_ml_kem_encapsulate(uint32_t variant,
                           const uint8_t *public_,
                           uintptr_t public_len,
                           const uint8_t *message,
                           uintptr_t message_len,
                           uint8_t *ciphertext,
                           uintptr_t *ciphertext_len,
                           uint8_t *shared);

/**
 * ML-KEM decapsulation (`variant`: 512, 768, or 1024).
 *
 * Writes the 32-byte shared secret to `shared` and returns `0` on success, or
 * `-1` on invalid variant, null pointers, or malformed key/ciphertext length.
 *
 * # Safety
 * - `private` and `ciphertext` must be valid for `private_len` and `ciphertext_len` readable bytes.
 * - `shared` must be valid for writing 32 bytes.
 */
int32_t crown_ml_kem_decapsulate(uint32_t variant,
                           const uint8_t *private_,
                           uintptr_t private_len,
                           const uint8_t *ciphertext,
                           uintptr_t ciphertext_len,
                           uint8_t *shared);

/**
 * Create a SipHash-2-4 MAC handle (`key_len == 16`, `output_len` 8 or 16).
 *
 * # Safety
 * `key` must be valid for `key_len` readable bytes.
 */
struct Mac *crown_mac_new_siphash(const uint8_t *key, uintptr_t key_len, uintptr_t output_len);

/**
 * Create a KMAC128 MAC handle with optional customization string `custom`.
 *
 * # Safety
 * - `key` must be valid for `key_len` readable bytes.
 * - `custom` must be valid for `custom_len` readable bytes (or null when `custom_len == 0`).
 */
struct Mac *crown_mac_new_kmac128(const uint8_t *key,
                            uintptr_t key_len,
                            const uint8_t *custom,
                            uintptr_t custom_len,
                            uintptr_t output_len);

/**
 * Create a KMAC256 MAC handle with optional customization string `custom`.
 *
 * # Safety
 * - `key` must be valid for `key_len` readable bytes.
 * - `custom` must be valid for `custom_len` readable bytes (or null when `custom_len == 0`).
 */
struct Mac *crown_mac_new_kmac256(const uint8_t *key,
                            uintptr_t key_len,
                            const uint8_t *custom,
                            uintptr_t custom_len,
                            uintptr_t output_len);

/**
 * Create an AES-CMAC handle (16-byte tag).
 *
 * # Safety
 * `key` must be valid for `key_len` readable bytes.
 */
struct Mac *crown_mac_new_cmac_aes(const uint8_t *key, uintptr_t key_len);

/**
 * Create an AES-GMAC handle (12-byte IV, 16-byte tag).
 *
 * # Safety
 * `key` and `iv` must be valid for `key_len` and `iv_len` readable bytes.
 */
struct Mac *crown_mac_new_gmac_aes(const uint8_t *key,
                             uintptr_t key_len,
                             const uint8_t *iv,
                             uintptr_t iv_len);

/**
 * Absorb `data[..len]` into the MAC state. Null `mac` or invalid `(NULL, len > 0)`
 * inputs are ignored without modifying state.
 *
 * # Safety
 * - `mac` must be null or a uniquely borrowed `Mac` handle.
 * - `data` must be valid for `len` readable bytes (or null when `len == 0`).
 */
void crown_mac_write(struct Mac *mac, const uint8_t *data, uintptr_t len);

/**
 * Finalize the MAC and write the tag into `out[..out_len]`.
 *
 * Returns the tag length on success, or `-1` on error. If `out` is null or
 * `out_len` is smaller than the MAC's output size, returns `-1` without
 * consuming the MAC state so the caller may retry with a larger buffer.
 *
 * # Safety
 * - `mac` must be null or a uniquely borrowed `Mac` handle.
 * - `out` must be valid for `out_len` writable bytes.
 */
int32_t crown_mac_sum(struct Mac *mac, uint8_t *out, uintptr_t out_len);

/**
 * Free a `Mac` handle. Passing null is a no-op.
 *
 * # Safety
 * `this` must be null or a pointer returned by `crown_mac_new_*` that has not
 * already been freed.
 */
void crown_mac_free(struct Mac *this_);

uint8_t *crown_aes_key_wrap(const uint8_t *key,
                      uintptr_t key_len,
                      const uint8_t *pt,
                      uintptr_t pt_len,
                      uintptr_t *out_len);

uint8_t *crown_aes_key_unwrap(const uint8_t *key,
                        uintptr_t key_len,
                        const uint8_t *ct,
                        uintptr_t ct_len,
                        uintptr_t *out_len);

uint8_t *crown_aes_key_wrap_padded(const uint8_t *key,
                             uintptr_t key_len,
                             const uint8_t *pt,
                             uintptr_t pt_len,
                             uintptr_t *out_len);

uint8_t *crown_aes_key_unwrap_padded(const uint8_t *key,
                               uintptr_t key_len,
                               const uint8_t *ct,
                               uintptr_t ct_len,
                               uintptr_t *out_len);

/**
 * FF1 decimal encrypt. Returns a newly allocated ASCII string.
 */
uint8_t *crown_ff1_encrypt_decimal(const uint8_t *key,
                             uintptr_t key_len,
                             const uint8_t *tweak,
                             uintptr_t tweak_len,
                             const uint8_t *input,
                             uintptr_t input_len,
                             uintptr_t *out_len);

uint8_t *crown_ff1_decrypt_decimal(const uint8_t *key,
                             uintptr_t key_len,
                             const uint8_t *tweak,
                             uintptr_t tweak_len,
                             const uint8_t *input,
                             uintptr_t input_len,
                             uintptr_t *out_len);

void crown_free_buf(uint8_t *p, uintptr_t len);

/**
 * Parse a certificate from PEM or DER. Returns an opaque handle, or null.
 */
struct Certificate *crown_certificate_parse(const uint8_t *data, uintptr_t len);

/**
 * Free a certificate handle.
 */
void crown_certificate_free(struct Certificate *certificate);

/**
 * The DER encoding of the certificate.
 */
int32_t crown_certificate_encode(const struct Certificate *certificate, uint8_t *out, uintptr_t *out_len);

/**
 * The PEM encoding of the certificate (with a trailing newline).
 */
int32_t crown_certificate_to_pem(const struct Certificate *certificate, uint8_t *out, uintptr_t *out_len);

/**
 * The subject name in RFC 4514 form.
 */
int32_t crown_certificate_subject(const struct Certificate *certificate,
                            uint8_t *out,
                            uintptr_t *out_len);

/**
 * The issuer name in RFC 4514 form.
 */
int32_t crown_certificate_issuer(const struct Certificate *certificate, uint8_t *out, uintptr_t *out_len);

/**
 * The serial number magnitude (big-endian, without the sign octet).
 */
int32_t crown_certificate_serial(const struct Certificate *certificate, uint8_t *out, uintptr_t *out_len);

/**
 * The validity window as Unix timestamps.
 */
int32_t crown_certificate_validity(const struct Certificate *certificate,
                             int64_t *not_before,
                             int64_t *not_after);

/**
 * Fingerprint with `hash`: 0=SHA-256, 1=SHA-1, 2=SHA-384, 3=SHA-512,
 * 4=SHA3-256, 5=SM3, 6=RIPEMD-160, 7=MD5.
 */
int32_t crown_certificate_fingerprint(const struct Certificate *certificate,
                                uint32_t hash,
                                uint8_t *out,
                                uintptr_t *out_len);

/**
 * The DER `SubjectPublicKeyInfo` of the certificate.
 */
int32_t crown_certificate_subject_public_key_info(const struct Certificate *certificate,
                                            uint8_t *out,
                                            uintptr_t *out_len);

/**
 * 1 when the subject equals the issuer, 0 otherwise.
 */
int32_t crown_certificate_is_self_signed(const struct Certificate *certificate);

/**
 * 1 when the certificate has the CA basic constraint, 0 otherwise.
 */
int32_t crown_certificate_is_ca(const struct Certificate *certificate);

/**
 * Verify the certificate signature with the issuer's public key.
 */
int32_t crown_certificate_verify_signature(const struct Certificate *certificate,
                                     const struct Certificate *issuer);

/**
 * Verify a certificate against its issuer: name chaining, CA constraints,
 * the signature and, when `check_time` is non-zero, the validity window at
 * `now` (Unix seconds; 0 means the current time is unavailable, which is
 * treated as expired).
 *
 * `sm2_id` selects the SM2 identity; pass null for the GM/T default.
 */
int32_t crown_certificate_verify(const struct Certificate *certificate,
                           const struct Certificate *issuer,
                           int64_t now,
                           int32_t check_time,
                           const uint8_t *sm2_id,
                           uintptr_t sm2_id_len);

/**
 * Parse a CSR from PEM or DER.
 */
struct Csr *crown_csr_parse(const uint8_t *data, uintptr_t len);

/**
 * Free a CSR handle.
 */
void crown_csr_free(struct Csr *csr);

/**
 * The DER encoding of the CSR.
 */
int32_t crown_csr_encode(const struct Csr *csr, uint8_t *out, uintptr_t *out_len);

/**
 * The subject name in RFC 4514 form.
 */
int32_t crown_csr_subject(const struct Csr *csr, uint8_t *out, uintptr_t *out_len);

/**
 * The DER `SubjectPublicKeyInfo` of the CSR.
 */
int32_t crown_csr_public_key_info(const struct Csr *csr, uint8_t *out, uintptr_t *out_len);

/**
 * Verify the CSR self-signature. `sm2_id` may be null for the GM/T default.
 */
int32_t crown_csr_verify_signature(const struct Csr *csr, const uint8_t *sm2_id, uintptr_t sm2_id_len);

/**
 * Parse a CRL from PEM or DER.
 */
struct Crl *crown_crl_parse(const uint8_t *data, uintptr_t len);

/**
 * Free a CRL handle.
 */
void crown_crl_free(struct Crl *crl);

/**
 * The DER encoding of the CRL.
 */
int32_t crown_crl_encode(const struct Crl *crl, uint8_t *out, uintptr_t *out_len);

/**
 * The issuer name in RFC 4514 form.
 */
int32_t crown_crl_issuer(const struct Crl *crl, uint8_t *out, uintptr_t *out_len);

/**
 * Verify the CRL signature with the issuer certificate. `sm2_id` may be
 * null for the GM/T default.
 */
int32_t crown_crl_verify_signature(const struct Crl *crl,
                             const struct Certificate *issuer,
                             const uint8_t *sm2_id,
                             uintptr_t sm2_id_len);

/**
 * 1 when `serial` (big-endian magnitude) is listed in the CRL, 0 when not.
 */
int32_t crown_crl_is_revoked(const struct Crl *crl, const uint8_t *serial, uintptr_t serial_len);

/**
 * Parse a PKCS#7 / CMS object from PEM or DER.
 */
struct Pkcs7 *crown_pkcs7_parse(const uint8_t *data, uintptr_t len);

/**
 * Free a PKCS#7 handle.
 */
void crown_pkcs7_free(struct Pkcs7 *pkcs7);

/**
 * 1 when the object is CMS SignedData, 0 otherwise.
 */
int32_t crown_pkcs7_is_signed_data(const struct Pkcs7 *pkcs7);

/**
 * Number of signers, or -1 when the object is not SignedData.
 */
int64_t crown_pkcs7_signer_count(const struct Pkcs7 *pkcs7);

/**
 * Number of embedded certificates, or -1 when not SignedData.
 */
int64_t crown_pkcs7_certificate_count(const struct Pkcs7 *pkcs7);

/**
 * Clone the embedded certificate at `index` into a new handle, or null.
 */
struct Certificate *crown_pkcs7_certificate(const struct Pkcs7 *pkcs7, uintptr_t index);

/**
 * The encapsulated content (fails for detached signatures).
 */
int32_t crown_pkcs7_content(const struct Pkcs7 *pkcs7, uint8_t *out, uintptr_t *out_len);

/**
 * Verify every signer. For detached signatures pass the content in
 * `detached`; pass null for attached content. `sm2_id` may be null for the
 * GM/T default. Returns 1 verified, 0 not, -1 on error.
 */
int32_t crown_pkcs7_verify(const struct Pkcs7 *pkcs7,
                     const uint8_t *detached,
                     uintptr_t detached_len,
                     const uint8_t *sm2_id,
                     uintptr_t sm2_id_len);

/**
 * Parse a PKCS#12 PFX (DER or PEM) with its password. Shrouded key bags are
 * decrypted with the password; the MAC is verified when present and its
 * result is exposed through `crown_pkcs12_mac_verified`.
 */
struct Pkcs12 *crown_pkcs12_parse(const uint8_t *data,
                            uintptr_t len,
                            const uint8_t *password,
                            uintptr_t password_len);

/**
 * Free a PKCS#12 handle.
 */
void crown_pkcs12_free(struct Pkcs12 *pkcs12);

/**
 * 1 when the PFX MAC verified, 0 when there is no MAC, -1 when it did not
 * verify.
 */
int32_t crown_pkcs12_mac_verified(const struct Pkcs12 *pkcs12);

/**
 * Number of bags in the PFX.
 */
int64_t crown_pkcs12_bag_count(const struct Pkcs12 *pkcs12);

/**
 * Kind of the bag at `index`: 0 certificate, 1 private key, 2 CRL,
 * 3 secret, 4 safeContents, 5 other; -1 on error.
 */
int32_t crown_pkcs12_bag_kind(const struct Pkcs12 *pkcs12, uintptr_t index);

/**
 * The `friendlyName` of the bag at `index`: 1 present, 0 absent, -2 buffer too
 * small (required length written to `*out_len`), -1 error (including null
 * `out_len`).
 */
int32_t crown_pkcs12_bag_friendly_name(const struct Pkcs12 *pkcs12,
                                 uintptr_t index,
                                 uint8_t *out,
                                 uintptr_t *out_len);

/**
 * Clone the certificate bag at `index` into a new handle, or null.
 */
struct Certificate *crown_pkcs12_bag_certificate(const struct Pkcs12 *pkcs12, uintptr_t index);

/**
 * Clone the CRL bag at `index` into a new handle, or null.
 */
struct Crl *crown_pkcs12_bag_crl(const struct Pkcs12 *pkcs12, uintptr_t index);

/**
 * The PKCS#8 DER of the key bag at `index`.
 */
int32_t crown_pkcs12_bag_private_key(const struct Pkcs12 *pkcs12,
                               uintptr_t index,
                               uint8_t *out,
                               uintptr_t *out_len);

/**
 * Decrypt a PKCS#8 `EncryptedPrivateKeyInfo` DER, writing plain PKCS#8 DER.
 */
int32_t crown_pkcs8_decrypt(const uint8_t *data,
                      uintptr_t len,
                      const uint8_t *password,
                      uintptr_t password_len,
                      uint8_t *out,
                      uintptr_t *out_len);

/**
 * Encrypt PKCS#8 DER with PBES2. `cipher`: 0=AES-128-CBC, 1=AES-192-CBC,
 * 2=AES-256-CBC, 3=3DES.
 */
int32_t crown_pkcs8_encrypt(const uint8_t *data,
                      uintptr_t len,
                      const uint8_t *password,
                      uintptr_t password_len,
                      uint32_t cipher,
                      uint32_t iterations,
                      uint8_t *out,
                      uintptr_t *out_len);

/**
 * The DER `SubjectPublicKeyInfo` of a PKCS#8 key.
 */
int32_t crown_pkcs8_public_key_info(const uint8_t *data, uintptr_t len, uint8_t *out, uintptr_t *out_len);

/**
 * A short algorithm name for a public key, for example "rsaEncryption"
 * for RSA, "id-ecPublicKey" for EC, or a dotted OID for unknown keys.
 */
int32_t crown_public_key_algorithm(const uint8_t *data, uintptr_t len, uint8_t *out, uintptr_t *out_len);

/**
 * Number of bits of a public key, or -1 when not meaningful.
 */
int64_t crown_public_key_bits(const uint8_t *data, uintptr_t len);

/**
 * The signature algorithm OID of a certificate as a dotted string.
 */
int32_t crown_certificate_signature_algorithm(const struct Certificate *certificate,
                                        uint8_t *out,
                                        uintptr_t *out_len);

/**
 * Whether the certificate signature algorithm is one crown can verify.
 */
int32_t crown_certificate_signature_supported(const struct Certificate *certificate);

/**
 * Create an empty certificate store.
 */
struct CertificateStore *crown_certificate_store_new(void);

/**
 * Free a certificate store.
 */
void crown_certificate_store_free(struct CertificateStore *store);

/**
 * Add a trust anchor.
 */
int32_t crown_certificate_store_add_trusted(struct CertificateStore *store,
                                      const struct Certificate *certificate);

/**
 * Add an untrusted intermediate certificate.
 */
int32_t crown_certificate_store_add_untrusted(struct CertificateStore *store,
                                        const struct Certificate *certificate);

/**
 * Add a CRL (DER) to the store.
 */
int32_t crown_certificate_store_add_crl(struct CertificateStore *store,
                                  const uint8_t *crl,
                                  uintptr_t crl_len);

/**
 * Verify `certificate` against the store.
 *
 * `purpose`: 0 any, 1 sslServer, 2 sslClient, 3 smimeSign, 4 smimeEncrypt,
 * 5 codeSigning, 6 ocspHelper, 7 timeStamping, 8 crlSign.
 * `flags` bitmask: 1 CRL check, 2 CRL check all, 4 policy check,
 * 8 explicit policy, 16 inhibit anyPolicy, 32 x509 strict, 64 partial chain,
 * 128 inhibit policy mapping.
 * Returns 1 verified, 0 not, -1 on error.
 */
int32_t crown_certificate_store_verify(const struct CertificateStore *store,
                                 const struct Certificate *certificate,
                                 int64_t now,
                                 int32_t check_time,
                                 uint32_t purpose,
                                 uint32_t flags);

/**
 * Encrypt `content` to one RSA recipient certificate (AES-256-CBC).
 * Output is a DER `ContentInfo`; use the query pattern for `out`.
 */
int32_t crown_cms_encrypt(const uint8_t *content,
                    uintptr_t content_len,
                    const struct Certificate *recipient,
                    uint8_t *out,
                    uintptr_t *out_len);

/**
 * Decrypt a CMS EnvelopedData (DER) with an RSA key (PKCS#8 DER) and its
 * certificate. Returns the plaintext with the query pattern.
 */
int32_t crown_cms_decrypt(const uint8_t *data,
                    uintptr_t data_len,
                    const uint8_t *key,
                    uintptr_t key_len,
                    const struct Certificate *certificate,
                    uint8_t *out,
                    uintptr_t *out_len);

/**
 * Decrypt a CMS EnvelopedData (DER) with a password recipient.
 */
int32_t crown_cms_decrypt_password(const uint8_t *data,
                             uintptr_t data_len,
                             const uint8_t *password,
                             uintptr_t password_len,
                             uint8_t *out,
                             uintptr_t *out_len);

/**
 * Verify an OCSP response (DER or PEM) against its issuer certificate.
 * Returns 1 verified, 0 not, -1 on error.
 */
int32_t crown_ocsp_response_verify(const uint8_t *response,
                             uintptr_t response_len,
                             const struct Certificate *issuer);

/**
 * Parse an attribute certificate from PEM or DER.
 */
struct AttributeCertificate *crown_attribute_certificate_parse(const uint8_t *data, uintptr_t len);

/**
 * Free an attribute certificate handle.
 */
void crown_attribute_certificate_free(struct AttributeCertificate *certificate);

/**
 * The DER encoding of the attribute certificate.
 */
int32_t crown_attribute_certificate_encode(const struct AttributeCertificate *certificate,
                                     uint8_t *out,
                                     uintptr_t *out_len);

/**
 * The PEM encoding of the attribute certificate.
 */
int32_t crown_attribute_certificate_to_pem(const struct AttributeCertificate *certificate,
                                     uint8_t *out,
                                     uintptr_t *out_len);

/**
 * The serial number magnitude.
 */
int32_t crown_attribute_certificate_serial(const struct AttributeCertificate *certificate,
                                     uint8_t *out,
                                     uintptr_t *out_len);

/**
 * Verify the attribute certificate against its issuer certificate,
 * optionally checking the validity window at `now`.
 */
int32_t crown_attribute_certificate_verify(const struct AttributeCertificate *certificate,
                                     const struct Certificate *issuer,
                                     int64_t now,
                                     int32_t check_time);

/**
 * Whether the attribute certificate holder is the given certificate.
 */
int32_t crown_attribute_certificate_holder_matches(const struct AttributeCertificate *certificate,
                                             const struct Certificate *holder);

/**
 * Verify a CMS AuthenticatedData object with an RSA/ECDH recipient key
 * (PKCS#8 DER) and certificate; returns the content with the query pattern.
 */
int32_t crown_cms_authdata_verify(const uint8_t *data,
                            uintptr_t data_len,
                            const uint8_t *key,
                            uintptr_t key_len,
                            const struct Certificate *certificate,
                            uint8_t *out,
                            uintptr_t *out_len);

/**
 * Verify a CMS AuthenticatedData object with a password recipient.
 */
int32_t crown_cms_authdata_verify_password(const uint8_t *data,
                                     uintptr_t data_len,
                                     const uint8_t *password,
                                     uintptr_t password_len,
                                     uint8_t *out,
                                     uintptr_t *out_len);

/**
 * Verify an RFC 3161 timestamp response (DER or PEM). When `request` is
 * given, its message imprint and nonce must match. Returns 1 verified,
 * 0 not, -1 on error.
 */
int32_t crown_ts_verify(const uint8_t *response,
                  uintptr_t response_len,
                  const struct Certificate *tsa,
                  const uint8_t *request,
                  uintptr_t request_len);

/**
 * Parse a CMP message from DER or PEM.
 */
struct CmpMessage *crown_cmp_message_parse(const uint8_t *data, uintptr_t len);

/**
 * Free a CMP message handle.
 */
void crown_cmp_message_free(struct CmpMessage *message);

/**
 * The protocol version (1..=3).
 */
int32_t crown_cmp_message_pvno(const struct CmpMessage *message);

/**
 * The body kind: 0 ir, 1 cr, 2 p10cr, 3 kur, 4 rr, 5 ccr, 6 pkiconf,
 * 7 genm, 8 genp, 9 error, 10 certConf, 11 pollReq, 12 pollRep, 13 other.
 */
int32_t crown_cmp_message_body_kind(const struct CmpMessage *message);

/**
 * The sender name.
 */
int32_t crown_cmp_message_sender(const struct CmpMessage *message, uint8_t *out, uintptr_t *out_len);

/**
 * The recipient name.
 */
int32_t crown_cmp_message_recipient(const struct CmpMessage *message, uint8_t *out, uintptr_t *out_len);

/**
 * Number of embedded extra certificates.
 */
int64_t crown_cmp_message_certificate_count(const struct CmpMessage *message);

/**
 * Verify the password-based protection (PBM).
 */
int32_t crown_cmp_message_verify_password(const struct CmpMessage *message,
                                    const uint8_t *password,
                                    uintptr_t password_len);

/**
 * Verify the signature-based protection against the signer in `extraCerts`.
 */
int32_t crown_cmp_message_verify_signature(const struct CmpMessage *message);

/**
 * ML-DSA key generation from a 32-byte seed (`variant`: 44, 65, or 87).
 *
 * `public_len` and `private_len` are input-output capacity parameters:
 * - Returns `-1` if `public_len` or `private_len` is null, or on invalid input.
 * - Returns `-2` if `public` or `private` is null or either capacity is too
 *   small, writing both required lengths without writing to either buffer.
 * - Returns `0` on success.
 *
 * # Safety
 * - `seed` must be valid for `seed_len` readable bytes.
 * - `public_len` and `private_len` must be valid for reading and writing `usize`.
 * - When non-null, `public` and `private` must be valid for writing at least
 *   `*public_len` and `*private_len` bytes respectively.
 */
int32_t crown_ml_dsa_keygen(uint32_t variant,
                      const uint8_t *seed,
                      uintptr_t seed_len,
                      uint8_t *public_,
                      uintptr_t *public_len,
                      uint8_t *private_,
                      uintptr_t *private_len);

/**
 * Sign `msg` with context `ctx` using ML-DSA (`variant`: 44, 65, or 87).
 *
 * `sig_len` is an input-output capacity parameter:
 * - Returns `-1` if `sig_len` is null or any input is invalid (including
 *   `(NULL, len > 0)` for `msg` or `ctx`).
 * - Returns `-2` if `sig` is null or `*sig_len` is too small, writing the
 *   required signature length to `*sig_len` without writing to `sig`.
 * - Returns `0` on success.
 *
 * # Safety
 * - `private` must be valid for `private_len` readable bytes.
 * - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
 *   (or null when their respective length is `0`).
 * - `sig_len` must be valid for reading and writing `usize`.
 * - When non-null, `sig` must be valid for writing at least `*sig_len` bytes.
 */
int32_t crown_ml_dsa_sign(uint32_t variant,
                    const uint8_t *private_,
                    uintptr_t private_len,
                    const uint8_t *msg,
                    uintptr_t msg_len,
                    const uint8_t *ctx,
                    uintptr_t ctx_len,
                    uint8_t *sig,
                    uintptr_t *sig_len);

/**
 * Verify an ML-DSA signature (`variant`: 44, 65, or 87).
 *
 * Returns `1` if valid, `0` if authentication fails, or `-1` on invalid
 * arguments (including `(NULL, len > 0)` for `msg` or `ctx`).
 *
 * # Safety
 * - `public` and `sig` must be valid for `public_len` and `sig_len` readable bytes.
 * - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
 *   (or null when their respective length is `0`).
 */
int32_t crown_ml_dsa_verify(uint32_t variant,
                      const uint8_t *public_,
                      uintptr_t public_len,
                      const uint8_t *msg,
                      uintptr_t msg_len,
                      const uint8_t *ctx,
                      uintptr_t ctx_len,
                      const uint8_t *sig,
                      uintptr_t sig_len);

/**
 * SLH-DSA key generation (`name` e.g. `"SLH-DSA-SHA2-128s"`, `seed` is `3n` bytes).
 *
 * `public_len` and `private_len` are input-output capacity parameters:
 * - Returns `-1` if `public_len` or `private_len` is null, or on invalid input.
 * - Returns `-2` if `public` or `private` is null or either capacity is too
 *   small, writing both required lengths without writing to either buffer.
 * - Returns `0` on success.
 *
 * # Safety
 * - `name` and `seed` must be valid for `name_len` and `seed_len` readable bytes.
 * - `public_len` and `private_len` must be valid for reading and writing `usize`.
 * - When non-null, `public` and `private` must be valid for writing at least
 *   `*public_len` and `*private_len` bytes respectively.
 */
int32_t crown_slh_dsa_keygen(const uint8_t *name,
                       uintptr_t name_len,
                       const uint8_t *seed,
                       uintptr_t seed_len,
                       uint8_t *public_,
                       uintptr_t *public_len,
                       uint8_t *private_,
                       uintptr_t *private_len);

/**
 * Sign `msg` with context `ctx` using SLH-DSA (`name` e.g. `"SLH-DSA-SHA2-128s"`).
 *
 * `sig_len` is an input-output capacity parameter:
 * - Returns `-1` if `sig_len` is null or any input is invalid (including
 *   `(NULL, len > 0)` for `msg` or `ctx`).
 * - Returns `-2` if `sig` is null or `*sig_len` is too small, writing the
 *   required signature length to `*sig_len` without writing to `sig`.
 * - Returns `0` on success.
 *
 * # Safety
 * - `name` and `private` must be valid for `name_len` and `private_len` readable bytes.
 * - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
 *   (or null when their respective length is `0`).
 * - `sig_len` must be valid for reading and writing `usize`.
 * - When non-null, `sig` must be valid for writing at least `*sig_len` bytes.
 */
int32_t crown_slh_dsa_sign(const uint8_t *name,
                     uintptr_t name_len,
                     const uint8_t *private_,
                     uintptr_t private_len,
                     const uint8_t *msg,
                     uintptr_t msg_len,
                     const uint8_t *ctx,
                     uintptr_t ctx_len,
                     uint8_t *sig,
                     uintptr_t *sig_len);

/**
 * Verify an SLH-DSA signature (`name` e.g. `"SLH-DSA-SHA2-128s"`).
 *
 * Returns `1` if valid, `0` if authentication fails, or `-1` on invalid
 * arguments (including `(NULL, len > 0)` for `msg` or `ctx`).
 *
 * # Safety
 * - `name`, `public`, and `sig` must be valid for their respective lengths.
 * - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
 *   (or null when their respective length is `0`).
 */
int32_t crown_slh_dsa_verify(const uint8_t *name,
                       uintptr_t name_len,
                       const uint8_t *public_,
                       uintptr_t public_len,
                       const uint8_t *msg,
                       uintptr_t msg_len,
                       const uint8_t *ctx,
                       uintptr_t ctx_len,
                       const uint8_t *sig,
                       uintptr_t sig_len);

/**
 * Ed25519 keygen. Writes 32-byte seed to `seed`, 32-byte public to `public`.
 */
int32_t crown_ed25519_keygen(uint8_t *seed, uint8_t *public_);

int32_t crown_ed25519_sign(const uint8_t *secret,
                     uintptr_t secret_len,
                     const uint8_t *msg,
                     uintptr_t msg_len,
                     uint8_t *sig);

int32_t crown_ed25519_verify(const uint8_t *public_,
                       uintptr_t public_len,
                       const uint8_t *msg,
                       uintptr_t msg_len,
                       const uint8_t *sig,
                       uintptr_t sig_len);

/**
 * Strict Ed25519 verification. Same ABI as `crown_ed25519_verify`, but rejects
 * non-canonical and small-order points.
 */
int32_t crown_ed25519_verify_strict(const uint8_t *public_,
                              uintptr_t public_len,
                              const uint8_t *msg,
                              uintptr_t msg_len,
                              const uint8_t *sig,
                              uintptr_t sig_len);

struct StreamCipher *crown_stream_cipher_new_aes_cfb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_aes_ctr(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_aes_ofb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_aria_cfb(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_aria_ctr(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_aria_ofb(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_blowfish_cfb(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_blowfish_ctr(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_blowfish_ofb(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_cast5_cfb(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_cast5_ctr(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_cast5_ofb(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_des_cfb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_des_ctr(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_des_ofb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_tripledes_cfb(const uint8_t *key,
                                                     uintptr_t key_len,
                                                     const uint8_t *iv,
                                                     uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_tripledes_ctr(const uint8_t *key,
                                                     uintptr_t key_len,
                                                     const uint8_t *iv,
                                                     uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_tripledes_ofb(const uint8_t *key,
                                                     uintptr_t key_len,
                                                     const uint8_t *iv,
                                                     uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_tea_cfb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_tea_ctr(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_tea_ofb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_twofish_cfb(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_twofish_ctr(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_twofish_ofb(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_xtea_cfb(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_xtea_ctr(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_xtea_ofb(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_idea_cfb(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_idea_ctr(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_idea_ofb(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_rc6_cfb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_rc6_ctr(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_rc6_ofb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_sm4_cfb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_sm4_ctr(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_sm4_ofb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_skipjack_cfb(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_skipjack_ctr(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_skipjack_ofb(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_kasumi_cfb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_kasumi_ctr(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_kasumi_ofb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_kseed_cfb(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_kseed_ctr(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_kseed_ofb(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_anubis_cfb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_anubis_ctr(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_anubis_ofb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_noekeon_cfb(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_noekeon_ctr(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_noekeon_ofb(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_khazad_cfb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_khazad_ctr(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_khazad_ofb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_serpent_cfb(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_serpent_ctr(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_serpent_ofb(const uint8_t *key,
                                                   uintptr_t key_len,
                                                   const uint8_t *iv,
                                                   uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_rc2_cfb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len,
                                               const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_rc2_ctr(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len,
                                               const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_rc2_ofb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len,
                                               const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_rc5_cfb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len,
                                               const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_rc5_ctr(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len,
                                               const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_rc5_ofb(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len,
                                               const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_camellia_cfb(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len,
                                                    const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_camellia_ctr(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len,
                                                    const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_camellia_ofb(const uint8_t *key,
                                                    uintptr_t key_len,
                                                    const uint8_t *iv,
                                                    uintptr_t iv_len,
                                                    const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_multi2_cfb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len,
                                                  const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_multi2_ctr(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len,
                                                  const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_multi2_ofb(const uint8_t *key,
                                                  uintptr_t key_len,
                                                  const uint8_t *iv,
                                                  uintptr_t iv_len,
                                                  const uintptr_t *rounds);

struct StreamCipher *crown_stream_cipher_new_rc4(const uint8_t *key, uintptr_t key_len);

struct StreamCipher *crown_stream_cipher_new_salsa20(const uint8_t *key,
                                               uintptr_t key_len,
                                               const uint8_t *iv,
                                               uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_chacha20(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_rabbit(const uint8_t *key,
                                              uintptr_t key_len,
                                              const uint8_t *iv,
                                              uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_sosemanuk(const uint8_t *key,
                                                 uintptr_t key_len,
                                                 const uint8_t *iv,
                                                 uintptr_t iv_len);

struct StreamCipher *crown_stream_cipher_new_sober128(const uint8_t *key,
                                                uintptr_t key_len,
                                                const uint8_t *iv,
                                                uintptr_t iv_len);

/**
 * Encrypt `inout[..len]` in place.
 *
 * Returns `0` on success, or `-1` on error (including null `cipher` or
 * `(NULL, len > 0)`).
 *
 * # Safety
 * - `cipher` must be null or a uniquely borrowed `StreamCipher` handle.
 * - `inout` must be valid for `len` writable bytes (or null when `len == 0`).
 */
int32_t crown_stream_cipher_encrypt(struct StreamCipher *cipher, uint8_t *inout, uintptr_t len);

/**
 * Decrypt `inout[..len]` in place.
 *
 * Returns `0` on success, or `-1` on error (including null `cipher` or
 * `(NULL, len > 0)`).
 *
 * # Safety
 * - `cipher` must be null or a uniquely borrowed `StreamCipher` handle.
 * - `inout` must be valid for `len` writable bytes (or null when `len == 0`).
 */
int32_t crown_stream_cipher_decrypt(struct StreamCipher *cipher, uint8_t *inout, uintptr_t len);

/**
 * Free a `StreamCipher` handle. Passing null is a no-op.
 *
 * # Safety
 * `cipher` must be null or a pointer returned by `crown_stream_cipher_new_*`
 * that has not already been freed.
 */
void crown_stream_cipher_free(struct StreamCipher *cipher);

struct Xts *crown_xts_new_aes(const uint8_t *key, uintptr_t key_len);

struct Xts *crown_xts_new_sm4_gb(const uint8_t *key, uintptr_t key_len);

struct Xts *crown_xts_new_sm4(const uint8_t *key, uintptr_t key_len);

/**
 * Encrypt `data[..data_len]` in place using XTS mode with `tweak[..tweak_len]`.
 *
 * Returns `0` on success, or `-1` on error.
 *
 * # Safety
 * - `xts` must be null or a valid `Xts` handle.
 * - `tweak` must be valid for `tweak_len` readable bytes.
 * - `data` must be valid for `data_len` writable bytes.
 */
int32_t crown_xts_encrypt(const struct Xts *xts,
                    const uint8_t *tweak,
                    uintptr_t tweak_len,
                    uint8_t *data,
                    uintptr_t data_len);

/**
 * Decrypt `data[..data_len]` in place using XTS mode with `tweak[..tweak_len]`.
 *
 * Returns `0` on success, or `-1` on error.
 *
 * # Safety
 * - `xts` must be null or a valid `Xts` handle.
 * - `tweak` must be valid for `tweak_len` readable bytes.
 * - `data` must be valid for `data_len` writable bytes.
 */
int32_t crown_xts_decrypt(const struct Xts *xts,
                    const uint8_t *tweak,
                    uintptr_t tweak_len,
                    uint8_t *data,
                    uintptr_t data_len);

/**
 * Free an `Xts` handle. Passing null is a no-op.
 *
 * # Safety
 * `this` must be null or a pointer returned by `crown_xts_new_*` that has not
 * already been freed.
 */
void crown_xts_free(struct Xts *this_);

/**
 * Fill `len` bytes with cryptographically secure random data.
 *
 * Returns 0 on success, -1 on failure.
 */
int32_t crown_random(uint8_t *buf, uintptr_t len);

/**
 * Allocate a big number with the value zero.
 */
struct BnHandle *crown_bn_new(void);

/**
 * Release a big number. NULL is ignored.
 */
void crown_bn_free(struct BnHandle *bn);

/**
 * Allocate a big number from a big-endian byte string (leading zeros are
 * accepted). Returns NULL on a NULL input.
 */
struct BnHandle *crown_bn_from_bin(const uint8_t *bin, uintptr_t len);

/**
 * Replace the value of `bn` with the big-endian integer in `bin`.
 *
 * Returns 0 on success, -1 on a NULL argument.
 */
int32_t crown_bn_set_from_bin(struct BnHandle *bn, const uint8_t *bin, uintptr_t len);

/**
 * Write the minimal big-endian encoding (no leading zeros, nothing at all
 * for zero) into `out`, which must hold at least `crown_bn_bytes` bytes.
 *
 * Returns the number of bytes written, or 0 if the value does not fit (or
 * `out` is NULL) — matching `BN_bn2bin`.
 */
uintptr_t crown_bn_to_bin(const struct BnHandle *bn, uint8_t *out, uintptr_t out_len);

/**
 * Number of significant bits (0 for zero).
 */
uintptr_t crown_bn_bits(const struct BnHandle *bn);

/**
 * Number of bytes needed for the minimal big-endian encoding (0 for zero).
 */
uintptr_t crown_bn_bytes(const struct BnHandle *bn);

/**
 * Set the value to a 32-bit word. Returns 0 on success.
 */
int32_t crown_bn_set_word(struct BnHandle *bn, uint32_t word);

/**
 * `a - b`. Returns NULL when the result would be negative or an argument is
 * NULL.
 */
struct BnHandle *crown_bn_sub(const struct BnHandle *a, const struct BnHandle *b);

/**
 * Copy the value of `src` into `dst`. Returns 0 on success, -1 on a NULL
 * argument.
 */
int32_t crown_bn_copy(struct BnHandle *dst, const struct BnHandle *src);

/**
 * Compare two big numbers: -1 if `a < b`, 0 if equal, 1 if `a > b`.
 * Returns -2 on a NULL argument.
 */
int32_t crown_bn_cmp(const struct BnHandle *a, const struct BnHandle *b);

/**
 * Generate a Diffie-Hellman key pair for the group `(p, g)`: writes the
 * private exponent to `*out_private` and `g^x mod p` to `*out_public`.
 *
 * Both outputs are freshly allocated and owned by the caller. Returns 0 on
 * success, -1 on failure.
 */
int32_t crown_dh_key_pair(const struct BnHandle *p,
                          const struct BnHandle *g,
                          struct BnHandle **out_private,
                          struct BnHandle **out_public);

/**
 * Compute the shared secret `peer^private mod p` and store it in
 * `*out_secret`. Returns 0 on success, -1 on failure.
 */
int32_t crown_dh_secret(const struct BnHandle *private_,
                        const struct BnHandle *peer,
                        const struct BnHandle *p,
                        struct BnHandle **out_secret);

/**
 * Validate a peer's DH public value: 1 when `1 < f < p - 1`, else 0.
 */
int32_t crown_dh_validate(const struct BnHandle *f, const struct BnHandle *p);

/**
 * Curve identifiers shared with the C side: 0 = P-256, 1 = P-384,
 * 2 = P-521.
 */
uintptr_t crown_ec_curve_field_bytes(uint32_t curve);

/**
 * Derive the public value for a 32-byte X25519 private key.
 *
 * Returns 0 on success, -1 on failure.
 */
int32_t crown_x25519_public(const uint8_t *private_, uint8_t *public_);

/**
 * X25519 key agreement. Returns 0 on success, -1 when the shared secret is
 * the all-zero value (low-order peer point) or an argument is NULL.
 */
int32_t crown_x25519(const uint8_t *private_, const uint8_t *peer_public, uint8_t *shared);

/**
 * Generate a fresh X25519 key pair into `private`/`public` (32 bytes each).
 * Returns 0 on success, -1 on failure.
 */
int32_t crown_x25519_keypair(uint8_t *private_, uint8_t *public_);

/**
 * Generate a fresh key pair on `curve` (0 = P-256, 1 = P-384, 2 = P-521).
 * Returns NULL on failure.
 */
struct EcKeyHandle *crown_ec_key_generate(uint32_t curve);

/**
 * Build a key from its components. `public_point` is the SEC1 encoding
 * (`0x04 || X || Y`); when it is NULL/empty the point is derived from the
 * private scalar. `private_scalar` may be NULL for a public-only key.
 *
 * Returns NULL on failure.
 */
struct EcKeyHandle *crown_ec_key_new(uint32_t curve,
                                     const uint8_t *private_scalar,
                                     uintptr_t scalar_len,
                                     const uint8_t *public_point,
                                     uintptr_t point_len);

/**
 * Curve id of a key handle (0 = P-256, 1 = P-384, 2 = P-521), or
 * `UINT32_MAX` on a NULL argument.
 */
uint32_t crown_ec_key_curve(const struct EcKeyHandle *key);

/**
 * Release a key handle. NULL is ignored.
 */
void crown_ec_key_free(struct EcKeyHandle *key);

/**
 * Write the SEC1 uncompressed public point into `out`.
 *
 * Returns the number of bytes written, or 0 on failure (including `out` too
 * small — the required size is `2 * field_bytes + 1`).
 */
uintptr_t crown_ec_key_public(const struct EcKeyHandle *key, uint8_t *out, uintptr_t out_len);

/**
 * ECDH: compute the shared secret (the X coordinate, left-padded to the
 * field size) between `key` (which must hold a private scalar) and the SEC1
 * `peer_point`.
 *
 * Returns the number of bytes written, or 0 on failure.
 */
uintptr_t crown_ecdh_compute(const struct EcKeyHandle *key,
                             const uint8_t *peer_point,
                             uintptr_t peer_len,
                             uint8_t *out,
                             uintptr_t out_len);

/**
 * ECDSA signature over an already-computed digest. The signature is
 * `r || s`, each left-padded to the field size (RFC 5656 / RFC 4253 wire
 * form).
 *
 * Returns the number of bytes written, or 0 on failure.
 */
uintptr_t crown_ecdsa_sign_digest(const struct EcKeyHandle *key,
                                  const uint8_t *digest,
                                  uintptr_t digest_len,
                                  uint8_t *out,
                                  uintptr_t out_len);

/**
 * ECDSA verification over an already-computed digest. `sig` is `r || s`,
 * each left-padded to the field size.
 *
 * Returns 1 when the signature is valid, 0 otherwise.
 */
int32_t crown_ecdsa_verify_digest(uint32_t curve,
                                  const uint8_t *public_point,
                                  uintptr_t point_len,
                                  const uint8_t *digest,
                                  uintptr_t digest_len,
                                  const uint8_t *sig,
                                  uintptr_t sig_len);

/**
 * Build a public-only RSA key from `n` and `e`. Returns NULL on failure.
 */
struct RsaKeyHandle *crown_rsa_new_public(const uint8_t *n,
                                          uintptr_t n_len,
                                          const uint8_t *e,
                                          uintptr_t e_len);

/**
 * Build an RSA key from its components. `d` and the CRT parameters
 * (`p`, `q`, `dp`, `dq`, `qinv`) may be NULL/empty for a public-only key;
 * the CRT parameters are optional even when `d` is present.
 *
 * Returns NULL on failure.
 */
struct RsaKeyHandle *crown_rsa_new_private(const uint8_t *n,
                                           uintptr_t n_len,
                                           const uint8_t *e,
                                           uintptr_t e_len,
                                           const uint8_t *d,
                                           uintptr_t d_len,
                                           const uint8_t *p,
                                           uintptr_t p_len,
                                           const uint8_t *q,
                                           uintptr_t q_len,
                                           const uint8_t *dp,
                                           uintptr_t dp_len,
                                           const uint8_t *dq,
                                           uintptr_t dq_len,
                                           const uint8_t *qinv,
                                           uintptr_t qinv_len);

/**
 * Release an RSA key handle. NULL is ignored.
 */
void crown_rsa_free(struct RsaKeyHandle *key);

/**
 * Write the RSA modulus (minimal big-endian) into `out`.
 *
 * Returns the number of bytes written, or 0 on failure.
 */
uintptr_t crown_rsa_n(const struct RsaKeyHandle *key, uint8_t *out, uintptr_t out_len);

/**
 * Write the RSA public exponent (minimal big-endian) into `out`.
 *
 * Returns the number of bytes written, or 0 on failure.
 */
uintptr_t crown_rsa_e(const struct RsaKeyHandle *key, uint8_t *out, uintptr_t out_len);

/**
 * Modulus size in bytes.
 */
uintptr_t crown_rsa_size(const struct RsaKeyHandle *key);

/**
 * PKCS#1 v1.5 signature over an already-computed digest.
 *
 * Returns the number of signature bytes written, or 0 on failure (wrong key
 * type, unknown digest length, or `out` too small).
 */
uintptr_t crown_rsa_sign_digest(const struct RsaKeyHandle *key,
                                const uint8_t *digest,
                                uintptr_t digest_len,
                                uint8_t *out,
                                uintptr_t out_len);

/**
 * PKCS#1 v1.5 verification of a signature over an already-computed digest.
 *
 * Returns 1 when the signature is valid, 0 otherwise.
 */
int32_t crown_rsa_verify_digest(const struct RsaKeyHandle *key,
                                const uint8_t *digest,
                                uintptr_t digest_len,
                                const uint8_t *sig,
                                uintptr_t sig_len);

/**
 * NUL-terminated crown version string matching `CARGO_PKG_VERSION`.
 */
const char *crown_version(void);


/**
 * HKDF-Extract (RFC 5869): PRK = HMAC-Hash(salt, IKM).
 * hash_id: 0 SHA-256 (out_len 32), 1 SHA-384 (48), 2 SHA-512 (64).
 * NULL,0 salt or IKM is empty. Returns 0 or -1.
 */
int32_t crown_hkdf_extract(int32_t hash_id,
                           const uint8_t *salt,
                           uintptr_t salt_len,
                           const uint8_t *ikm,
                           uintptr_t ikm_len,
                           uint8_t *out,
                           uintptr_t out_len);
int32_t crown_hkdf_expand(int32_t hash_id,
                          const uint8_t *prk,
                          uintptr_t prk_len,
                          const uint8_t *info,
                          uintptr_t info_len,
                          uint8_t *out,
                          uintptr_t out_len);
int32_t crown_hkdf_derive(int32_t hash_id,
                          const uint8_t *salt,
                          uintptr_t salt_len,
                          const uint8_t *ikm,
                          uintptr_t ikm_len,
                          const uint8_t *info,
                          uintptr_t info_len,
                          uint8_t *out,
                          uintptr_t out_len);

/** PBKDF2-HMAC-SHA256. iterations must be 1..=2000000. out_len 1..=1024. */
int32_t crown_pbkdf2_hmac_sha256(const uint8_t *password,
                                 uintptr_t pw_len,
                                 const uint8_t *salt,
                                 uintptr_t salt_len,
                                 uint32_t iterations,
                                 uint8_t *out,
                                 uintptr_t out_len);

/**
 * Argon2id. time 1..=16, memory_kib 8..=65536, threads 1..=8, out_len 1..=1024.
 * verify returns 1 match, 0 mismatch, -1 error.
 */
int32_t crown_argon2id_key(const uint8_t *password,
                           uintptr_t pw_len,
                           const uint8_t *salt,
                           uintptr_t salt_len,
                           uint32_t time,
                           uint32_t memory_kib,
                           uint8_t threads,
                           uint8_t *out,
                           uintptr_t out_len);
int32_t crown_argon2id_verify(const uint8_t *password,
                              uintptr_t pw_len,
                              const uint8_t *salt,
                              uintptr_t salt_len,
                              uint32_t time,
                              uint32_t memory_kib,
                              uint8_t threads,
                              const uint8_t *expected,
                              uintptr_t expected_len);

/** scrypt. log_n is log2(N), 1..=20. r 1..=32. p 1..=16. */
int32_t crown_scrypt_key(const uint8_t *password,
                         uintptr_t pw_len,
                         const uint8_t *salt,
                         uintptr_t salt_len,
                         uint8_t log_n,
                         uint32_t r,
                         uint32_t p,
                         uint8_t *out,
                         uintptr_t out_len);
int32_t crown_scrypt_verify(const uint8_t *password,
                            uintptr_t pw_len,
                            const uint8_t *salt,
                            uintptr_t salt_len,
                            uint8_t log_n,
                            uint32_t r,
                            uint32_t p,
                            const uint8_t *expected,
                            uintptr_t expected_len);

/** bcrypt. cost 4..=31. Hash output uses the query-capacity protocol. */
int32_t crown_bcrypt_hash(const uint8_t *password,
                          uintptr_t pw_len,
                          uint32_t cost,
                          uint8_t *out,
                          uintptr_t *out_len);
int32_t crown_bcrypt_verify(const uint8_t *hashed,
                            uintptr_t hashed_len,
                            const uint8_t *password,
                            uintptr_t pw_len);

/** Ed448. Seed and public key are 57 bytes. Signature is 114 bytes. NULL,0 context is empty. */
int32_t crown_ed448_keygen(uint8_t *seed, uint8_t *public_key);
int32_t crown_ed448_sign(const uint8_t *secret,
                         uintptr_t secret_len,
                         const uint8_t *msg,
                         uintptr_t msg_len,
                         const uint8_t *context,
                         uintptr_t context_len,
                         uint8_t *sig);
int32_t crown_ed448_verify(const uint8_t *public_key,
                           uintptr_t public_len,
                           const uint8_t *msg,
                           uintptr_t msg_len,
                           const uint8_t *context,
                           uintptr_t context_len,
                           const uint8_t *sig,
                           uintptr_t sig_len);
int32_t crown_ed448_verify_strict(const uint8_t *public_key,
                                  uintptr_t public_len,
                                  const uint8_t *msg,
                                  uintptr_t msg_len,
                                  const uint8_t *context,
                                  uintptr_t context_len,
                                  const uint8_t *sig,
                                  uintptr_t sig_len);

/** X448. All buffers are 56 bytes. */
int32_t crown_x448_keypair(uint8_t *private_key, uint8_t *public_key);
int32_t crown_x448_compute(const uint8_t *private_key,
                           const uint8_t *peer_public,
                           uint8_t *shared);

/** SM2. Private key 32 bytes, public key 65-byte uncompressed SEC1, signature 64-byte r||s. NULL,0 id is the default. */
int32_t crown_sm2_keygen(uint8_t *private_key, uint8_t *public_key);
int32_t crown_sm2_sign(const uint8_t *private_key,
                       uintptr_t private_len,
                       const uint8_t *msg,
                       uintptr_t msg_len,
                       const uint8_t *id,
                       uintptr_t id_len,
                       uint8_t *sig);
int32_t crown_sm2_verify(const uint8_t *public_key,
                         uintptr_t public_len,
                         const uint8_t *msg,
                         uintptr_t msg_len,
                         const uint8_t *id,
                         uintptr_t id_len,
                         const uint8_t *sig,
                         uintptr_t sig_len);

/**
 * RSA key generation. bits must be even and in 2048..=8192.
 * e must be odd and >= 3.
 */
struct RsaKeyHandle *crown_rsa_keygen(uintptr_t bits, uint64_t e);

/**
 * RSA-PSS and RSA-OAEP. digest_id: 0 SHA-256, 1 SHA-384, 2 SHA-512.
 * sign/encrypt/decrypt use the query-capacity protocol.
 * verify returns 1, 0, or -1. label NULL,0 is empty.
 */
int32_t crown_rsa_sign_pss(const struct RsaKeyHandle *key,
                           int32_t digest_id,
                           const uint8_t *msg,
                           uintptr_t msg_len,
                           uintptr_t salt_len,
                           uint8_t *out,
                           uintptr_t *out_len);
int32_t crown_rsa_verify_pss(const struct RsaKeyHandle *key,
                             int32_t digest_id,
                             const uint8_t *msg,
                             uintptr_t msg_len,
                             const uint8_t *sig,
                             uintptr_t sig_len,
                             uintptr_t salt_len);
int32_t crown_rsa_encrypt_oaep(const struct RsaKeyHandle *key,
                               int32_t digest_id,
                               const uint8_t *msg,
                               uintptr_t msg_len,
                               const uint8_t *label,
                               uintptr_t label_len,
                               uint8_t *out,
                               uintptr_t *out_len);
int32_t crown_rsa_decrypt_oaep(const struct RsaKeyHandle *key,
                               int32_t digest_id,
                               const uint8_t *ct,
                               uintptr_t ct_len,
                               const uint8_t *label,
                               uintptr_t label_len,
                               uint8_t *out,
                               uintptr_t *out_len);

/**
 * HPKE Base seal/open (RFC 9180).
 * kem_id: 0 X25519, 1 P-256, 2 P-384.
 * kdf_id: 0 HKDF-SHA256, 1 HKDF-SHA384.
 * aead_id: 0 AES-128-GCM, 1 AES-256-GCM, 2 ChaCha20-Poly1305.
 * Outputs use the query-capacity protocol.
 */
int32_t crown_hpke_seal_base(int32_t kem_id,
                             int32_t kdf_id,
                             int32_t aead_id,
                             const uint8_t *pk_r,
                             uintptr_t pk_r_len,
                             const uint8_t *info,
                             uintptr_t info_len,
                             const uint8_t *aad,
                             uintptr_t aad_len,
                             const uint8_t *plaintext,
                             uintptr_t plaintext_len,
                             uint8_t *enc_out,
                             uintptr_t *enc_len,
                             uint8_t *ct_out,
                             uintptr_t *ct_len);
int32_t crown_hpke_open_base(int32_t kem_id,
                             int32_t kdf_id,
                             int32_t aead_id,
                             const uint8_t *enc,
                             uintptr_t enc_len,
                             const uint8_t *sk_r,
                             uintptr_t sk_r_len,
                             const uint8_t *info,
                             uintptr_t info_len,
                             const uint8_t *aad,
                             uintptr_t aad_len,
                             const uint8_t *ciphertext,
                             uintptr_t ciphertext_len,
                             uint8_t *out,
                             uintptr_t *out_len);

/** 1 match, 0 mismatch, -1 error. */
int32_t crown_certificate_check_host(const struct Certificate *certificate,
                                     const uint8_t *host,
                                     uintptr_t host_len);
int32_t crown_certificate_check_ip(const struct Certificate *certificate,
                                   const uint8_t *ip,
                                   uintptr_t ip_len);
int32_t crown_certificate_check_email(const struct Certificate *certificate,
                                      const uint8_t *email,
                                      uintptr_t email_len);

/** Add a PEM or DER CRL. Returns 0 or -1. */
int32_t crown_certificate_store_add_crl_pem(struct CertificateStore *store,
                                            const uint8_t *pem_or_der,
                                            uintptr_t len);

/**
 * Extended path validation. max_depth 0 means 100. dns_name NULL,0 skips the
 * hostname check. flags bit 128 is inhibit_map. *out_verify_err_code receives
 * 0, a positive X509_V_ERR_* code, or -1.
 */
int32_t crown_certificate_store_verify_ex(const struct CertificateStore *store,
                                          const struct Certificate *certificate,
                                          int64_t now_unix,
                                          int32_t has_now,
                                          uint32_t purpose,
                                          uint32_t flags,
                                          uintptr_t max_depth,
                                          const uint8_t *dns_name,
                                          uintptr_t dns_name_len,
                                          int32_t *out_verify_err_code);

#ifdef __cplusplus
}
#endif

#endif  /* crown_H */
