/*
 * Hybrid post-quantum key wrapping and signatures, added by qubit-proof. See qp_pq.h.
 *
 * Wire format v1 (docs/wire-format.md in qubit-proof):
 *   kid       = SHA-256(DER SubjectPublicKeyInfo of the classical key the caller passes in)
 *   wrapped   = "QPKW" 0x01 || ML-KEM-768 ciphertext (1088) || X25519 ephemeral public (32) || iv (12)
 *               || AES-256-GCM(secret) || tag (16)
 *               kek = HKDF-SHA256(salt = "", ikm = ss_mlkem || ss_x25519,
 *                                 info = "qubit-proof/key-wrap/v1" || kid || ct || epk || xpk, 32)
 *   signature = "QPSG" 0x01 || uint16_be(len(classical)) || classical
 *               || ML-DSA-65(ctx = "qubit-proof/sign/v1" || kid)
 *
 * Built only on OpenSSL 3.5+ EVP APIs. C99, no other dependencies.
 */
#include "qp_pq.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "qubit-proof's qp_pq.c needs OpenSSL 3.5 or later (ML-KEM-768 and ML-DSA-65)"
#endif

#define QP_KW_HEADER_LEN 5
#define QP_EK_LEN 1184
#define QP_KEM_SEED_LEN 64
#define QP_X_LEN 32
#define QP_KEM_CT_LEN 1088
#define QP_SS_LEN 32
#define QP_KID_LEN 32
#define QP_IV_LEN 12
#define QP_TAG_LEN 16
#define QP_KW_PUBLIC_LEN (QP_EK_LEN + QP_X_LEN)
#define QP_KW_SECRET_LEN (QP_KEM_SEED_LEN + QP_X_LEN)
#define QP_KW_OVERHEAD (QP_KW_HEADER_LEN + QP_KEM_CT_LEN + QP_X_LEN + QP_IV_LEN + QP_TAG_LEN)

#define QP_SIG_MAGIC_LEN 5
#define QP_SIG_PREFIX_LEN (QP_SIG_MAGIC_LEN + 2)
#define QP_DSA_SEED_LEN 32
#define QP_DSA_PUBLIC_LEN 1952
#define QP_DSA_SIG_LEN 3309

static const unsigned char QP_KW_HEADER[QP_KW_HEADER_LEN] = { 0x51, 0x50, 0x4b, 0x57, 0x01 }; /* "QPKW" 1 */
static const unsigned char QP_SIG_MAGIC[QP_SIG_MAGIC_LEN] = { 0x51, 0x50, 0x53, 0x47, 0x01 }; /* "QPSG" 1 */
static const char QP_KW_INFO[] = "qubit-proof/key-wrap/v1";
static const char QP_SIGN_CONTEXT[] = "qubit-proof/sign/v1";

/* ------------------------------------------------------------------------------------------------ */
/* Errors and one-time warnings                                                                      */

static void qp_error(const char *message)
{
    ERR_raise_data(ERR_LIB_USER, ERR_R_OPERATION_FAIL, "qubit-proof: %s", message);
}

static CRYPTO_ONCE qp_warn_kw_once = CRYPTO_ONCE_STATIC_INIT;
static CRYPTO_ONCE qp_warn_sign_once = CRYPTO_ONCE_STATIC_INIT;
static CRYPTO_ONCE qp_warn_verify_once = CRYPTO_ONCE_STATIC_INIT;

static void qp_warn_kw(void)
{
    fprintf(stderr, "qubit-proof: PQ_KEY_WRAP_PUBLIC is not set, so keys are still wrapped with RSA. "
                    "Set it to turn on hybrid wrapping.\n");
}

static void qp_warn_sign(void)
{
    fprintf(stderr, "qubit-proof: PQ_SIGN_SECRET is not set, so signatures are made the old way. "
                    "Set it to add ML-DSA-65.\n");
}

static void qp_warn_verify(void)
{
    fprintf(stderr, "qubit-proof: PQ_SIGN_PUBLIC is not set, so only the classical part of hybrid "
                    "signatures is checked.\n");
}

static int qp_env_is(const char *name, const char *value)
{
    const char *v = getenv(name);
    return v != NULL && strcmp(v, value) == 0;
}

/* ------------------------------------------------------------------------------------------------ */
/* Keys: test overrides, then environment variables (base64)                                         */

typedef struct {
    unsigned char *data;
    size_t len;
} qp_key;

static qp_key qp_kw_public, qp_kw_secret, qp_sign_public, qp_sign_secret;

static int qp_key_set(qp_key *key, const unsigned char *data, size_t len)
{
    OPENSSL_clear_free(key->data, key->len);
    key->data = NULL;
    key->len = 0;
    if (data == NULL)
        return 1;
    key->data = OPENSSL_memdup(data, len);
    if (key->data == NULL)
        return 0;
    key->len = len;
    return 1;
}

static int qp_is_space(char c)
{
    return c == ' ' || c == '\n' || c == '\r' || c == '\t';
}

/* Decodes padded standard base64. Returns NULL on bad input. */
static unsigned char *qp_b64_decode(const char *text, size_t *out_len)
{
    size_t start = 0, end = strlen(text), n, pad = 0;
    unsigned char *out;
    int decoded;

    while (start < end && qp_is_space(text[start]))
        start++;
    while (end > start && qp_is_space(text[end - 1]))
        end--;
    n = end - start;
    if (n == 0 || n % 4 != 0 || n > (size_t)INT_MAX)
        return NULL;
    if (text[end - 1] == '=')
        pad++;
    if (text[end - 2] == '=')
        pad++;
    out = OPENSSL_malloc(n / 4 * 3);
    if (out == NULL)
        return NULL;
    decoded = EVP_DecodeBlock(out, (const unsigned char *)text + start, (int)n);
    if (decoded < 0 || (size_t)decoded < pad) {
        OPENSSL_free(out);
        return NULL;
    }
    *out_len = (size_t)decoded - pad;
    return out;
}

static char *qp_b64_encode(const unsigned char *data, size_t len)
{
    char *out;
    if (len > (size_t)INT_MAX / 2)
        return NULL;
    out = OPENSSL_malloc((len + 2) / 3 * 4 + 1);
    if (out != NULL)
        EVP_EncodeBlock((unsigned char *)out, data, (int)len);
    return out;
}

/* 1: found (copy in *out, free with OPENSSL_clear_free), 0: not configured, -1: not valid base64. */
static int qp_find_key(const qp_key *override, const char *env, unsigned char **out, size_t *len)
{
    const char *value;
    if (override->data != NULL) {
        *out = OPENSSL_memdup(override->data, override->len);
        *len = override->len;
        return *out != NULL ? 1 : -1;
    }
    value = getenv(env);
    if (value == NULL || value[0] == '\0')
        return 0;
    *out = qp_b64_decode(value, len);
    return *out != NULL ? 1 : -1;
}

/* ------------------------------------------------------------------------------------------------ */
/* Primitives                                                                                        */

/* ML-KEM-768 or ML-DSA-65 key pair from its FIPS 203 / FIPS 204 seed. */
static EVP_PKEY *qp_keygen_from_seed(const char *alg, const unsigned char *seed, size_t seed_len)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed, seed_len);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_params(ctx, params) <= 0
        || EVP_PKEY_generate(ctx, &pkey) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static EVP_PKEY *qp_public_from_bytes(const char *alg, const unsigned char *pub, size_t len)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub, len);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int qp_get_public(const EVP_PKEY *pkey, unsigned char *out, size_t len)
{
    size_t got = 0;
    return EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, out, len, &got) == 1 && got == len;
}

/* kid: SHA-256 of the classical key's DER SubjectPublicKeyInfo (public part only, also for a private key). */
static int qp_key_id(const EVP_PKEY *classical, unsigned char kid[QP_KID_LEN])
{
    unsigned char *der = NULL;
    int len, ok;

    if (classical == NULL) {
        qp_error("the OpenSSL context has no key");
        return 0;
    }
    len = i2d_PUBKEY(classical, &der);
    ok = len > 0 && EVP_Digest(der, (size_t)len, kid, NULL, EVP_sha256(), NULL) == 1;
    OPENSSL_free(der);
    if (!ok)
        qp_error("could not encode the classical public key");
    return ok;
}

static int qp_x25519_public(const EVP_PKEY *key, unsigned char out[QP_X_LEN])
{
    size_t len = QP_X_LEN;
    return EVP_PKEY_get_raw_public_key(key, out, &len) == 1 && len == QP_X_LEN;
}

/* X25519(priv, peer); fails on an all-zero result. */
static int qp_x25519(EVP_PKEY *priv, const unsigned char peer_bytes[QP_X_LEN], unsigned char out[QP_SS_LEN])
{
    int ok = 0;
    size_t len = QP_SS_LEN, i;
    unsigned char acc = 0;
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", NULL, peer_bytes, QP_X_LEN);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);

    if (peer != NULL && ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1
        && EVP_PKEY_derive(ctx, out, &len) == 1 && len == QP_SS_LEN) {
        for (i = 0; i < QP_SS_LEN; i++)
            acc |= out[i];
        ok = acc != 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return ok;
}

static int qp_kek(const unsigned char ss_m[QP_SS_LEN], const unsigned char ss_x[QP_SS_LEN],
                  const unsigned char kid[QP_KID_LEN], const unsigned char *ct, const unsigned char *epk,
                  const unsigned char *xpk, unsigned char kek[32])
{
    unsigned char ikm[2 * QP_SS_LEN];
    unsigned char info[sizeof(QP_KW_INFO) - 1 + QP_KID_LEN + QP_KEM_CT_LEN + 2 * QP_X_LEN];
    size_t o = 0;
    int ok = 0;
    OSSL_PARAM params[4];
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;

    memcpy(ikm, ss_m, QP_SS_LEN);
    memcpy(ikm + QP_SS_LEN, ss_x, QP_SS_LEN);
    memcpy(info + o, QP_KW_INFO, sizeof(QP_KW_INFO) - 1);
    o += sizeof(QP_KW_INFO) - 1;
    memcpy(info + o, kid, QP_KID_LEN);
    o += QP_KID_LEN;
    memcpy(info + o, ct, QP_KEM_CT_LEN);
    o += QP_KEM_CT_LEN;
    memcpy(info + o, epk, QP_X_LEN);
    o += QP_X_LEN;
    memcpy(info + o, xpk, QP_X_LEN);
    o += QP_X_LEN;

    /* No salt parameter: HKDF then uses HashLen zero bytes, the same as salt = "" (RFC 5869). */
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm, sizeof(ikm));
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, o);
    params[3] = OSSL_PARAM_construct_end();
    if (kctx != NULL && EVP_KDF_derive(kctx, kek, 32, params) == 1)
        ok = 1;
    OPENSSL_cleanse(ikm, sizeof(ikm));
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ok;
}

/* AES-256-GCM with the wire-format header as AAD. out gets ciphertext || tag. */
static int qp_seal(const unsigned char kek[32], const unsigned char iv[QP_IV_LEN],
                   const unsigned char *in, size_t inlen, unsigned char *out)
{
    int ok = 0, len = 0, fin = 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();

    if (c != NULL && EVP_EncryptInit_ex2(c, EVP_aes_256_gcm(), kek, iv, NULL) == 1
        && EVP_EncryptUpdate(c, NULL, &len, QP_KW_HEADER, QP_KW_HEADER_LEN) == 1
        && (inlen == 0 || EVP_EncryptUpdate(c, out, &len, in, (int)inlen) == 1)
        && EVP_EncryptFinal_ex(c, out + (inlen == 0 ? 0 : len), &fin) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, QP_TAG_LEN, out + inlen) == 1)
        ok = 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

static int qp_open(const unsigned char kek[32], const unsigned char iv[QP_IV_LEN],
                   const unsigned char *sealed, size_t body_len, unsigned char *out)
{
    int ok = 0, len = 0, fin = 0;
    unsigned char tag[QP_TAG_LEN];
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();

    memcpy(tag, sealed + body_len, QP_TAG_LEN);
    if (c != NULL && EVP_DecryptInit_ex2(c, EVP_aes_256_gcm(), kek, iv, NULL) == 1
        && EVP_DecryptUpdate(c, NULL, &len, QP_KW_HEADER, QP_KW_HEADER_LEN) == 1
        && (body_len == 0 || EVP_DecryptUpdate(c, out, &len, sealed, (int)body_len) == 1)
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, QP_TAG_LEN, tag) == 1
        && EVP_DecryptFinal_ex(c, out + (body_len == 0 ? 0 : len), &fin) > 0)
        ok = 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* ------------------------------------------------------------------------------------------------ */
/* Hybrid key wrap                                                                                   */

int qp_is_hybrid_wrapped(const unsigned char *value, size_t len)
{
    return value != NULL && len >= QP_KW_OVERHEAD && memcmp(value, QP_KW_HEADER, QP_KW_HEADER_LEN) == 0;
}

static int qp_wrap(const unsigned char *pub, size_t pub_len, const EVP_PKEY *rsa, unsigned char *out,
                   size_t *outlen, const unsigned char *in, size_t inlen)
{
    int ok = 0;
    size_t need, ct_len = QP_KEM_CT_LEN, ss_len = QP_SS_LEN;
    unsigned char ss_m[QP_SS_LEN], ss_x[QP_SS_LEN], kid[QP_KID_LEN], kek[32];
    unsigned char *ct, *epk, *iv;
    const unsigned char *xpk = pub + QP_EK_LEN;
    EVP_PKEY *ek = NULL, *eph = NULL;
    EVP_PKEY_CTX *kem = NULL;

    if (outlen == NULL || (in == NULL && inlen > 0)) {
        qp_error("invalid arguments");
        return 0;
    }
    if (pub_len != QP_KW_PUBLIC_LEN) {
        qp_error("PQ_KEY_WRAP_PUBLIC must be 1216 bytes");
        return 0;
    }
    if (inlen > (size_t)INT_MAX - QP_KW_OVERHEAD) {
        qp_error("input too long");
        return 0;
    }
    need = QP_KW_OVERHEAD + inlen;
    if (out == NULL) {
        *outlen = need;
        return 1;
    }
    if (*outlen < need) {
        qp_error("output buffer too small for a hybrid wrapped key; size it with a NULL buffer first");
        return 0;
    }
    if (!qp_key_id(rsa, kid))
        return 0;

    ct = out + QP_KW_HEADER_LEN;
    epk = ct + QP_KEM_CT_LEN;
    iv = epk + QP_X_LEN;
    ek = qp_public_from_bytes("ML-KEM-768", pub, QP_EK_LEN);
    kem = ek != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, ek, NULL) : NULL;
    if (kem == NULL || EVP_PKEY_encapsulate_init(kem, NULL) != 1
        || EVP_PKEY_encapsulate(kem, ct, &ct_len, ss_m, &ss_len) != 1 || ct_len != QP_KEM_CT_LEN
        || ss_len != QP_SS_LEN) {
        qp_error("ML-KEM-768 encapsulation failed; check PQ_KEY_WRAP_PUBLIC");
        goto done;
    }
    eph = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    if (eph == NULL || !qp_x25519_public(eph, epk) || !qp_x25519(eph, xpk, ss_x)) {
        qp_error("X25519 failed; check PQ_KEY_WRAP_PUBLIC");
        goto done;
    }
    if (!qp_kek(ss_m, ss_x, kid, ct, epk, xpk, kek) || RAND_bytes(iv, QP_IV_LEN) != 1
        || !qp_seal(kek, iv, in, inlen, iv + QP_IV_LEN)) {
        qp_error("key derivation or AES-256-GCM failed");
        goto done;
    }
    memcpy(out, QP_KW_HEADER, QP_KW_HEADER_LEN);
    *outlen = need;
    ok = 1;
done:
    if (!ok)
        OPENSSL_cleanse(out, need);
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    OPENSSL_cleanse(kek, sizeof(kek));
    EVP_PKEY_CTX_free(kem);
    EVP_PKEY_free(ek);
    EVP_PKEY_free(eph);
    return ok;
}

int qp_EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                        const unsigned char *in, size_t inlen)
{
    unsigned char *pub = NULL;
    size_t pub_len = 0;
    int found, ok;

    if (qp_env_is("KEY_WRAP_MODE", "rsa"))
        return EVP_PKEY_encrypt(ctx, out, outlen, in, inlen);
    found = qp_find_key(&qp_kw_public, "PQ_KEY_WRAP_PUBLIC", &pub, &pub_len);
    if (found < 0) {
        qp_error("PQ_KEY_WRAP_PUBLIC is not valid base64");
        return 0;
    }
    if (found == 0) {
        if (qp_env_is("KEY_WRAP_MODE", "hybrid")) {
            qp_error("KEY_WRAP_MODE=hybrid but PQ_KEY_WRAP_PUBLIC is not set");
            return 0;
        }
        CRYPTO_THREAD_run_once(&qp_warn_kw_once, qp_warn_kw);
        return EVP_PKEY_encrypt(ctx, out, outlen, in, inlen);
    }
    ok = qp_wrap(pub, pub_len, EVP_PKEY_CTX_get0_pkey(ctx), out, outlen, in, inlen);
    OPENSSL_clear_free(pub, pub_len);
    return ok;
}

static int qp_unwrap(const unsigned char *secret, size_t secret_len, const EVP_PKEY *rsa, unsigned char *out,
                     const unsigned char *in, size_t inlen)
{
    int ok = 0;
    size_t ss_len = QP_SS_LEN, body_len = inlen - QP_KW_OVERHEAD;
    unsigned char ss_m[QP_SS_LEN], ss_x[QP_SS_LEN], xpk[QP_X_LEN], kid[QP_KID_LEN], kek[32];
    const unsigned char *ct = in + QP_KW_HEADER_LEN, *epk = ct + QP_KEM_CT_LEN, *iv = epk + QP_X_LEN;
    EVP_PKEY *dk = NULL, *xsk = NULL;
    EVP_PKEY_CTX *kem = NULL;

    if (secret_len != QP_KW_SECRET_LEN) {
        qp_error("PQ_KEY_WRAP_SECRET must be 96 bytes");
        return 0;
    }
    if (!qp_key_id(rsa, kid))
        return 0;
    dk = qp_keygen_from_seed("ML-KEM-768", secret, QP_KEM_SEED_LEN);
    kem = dk != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, dk, NULL) : NULL;
    if (kem == NULL || EVP_PKEY_decapsulate_init(kem, NULL) != 1
        || EVP_PKEY_decapsulate(kem, ss_m, &ss_len, ct, QP_KEM_CT_LEN) != 1 || ss_len != QP_SS_LEN) {
        qp_error("ML-KEM-768 decapsulation failed");
        goto done;
    }
    xsk = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, secret + QP_KEM_SEED_LEN, QP_X_LEN);
    if (xsk == NULL || !qp_x25519_public(xsk, xpk) || !qp_x25519(xsk, epk, ss_x)
        || !qp_kek(ss_m, ss_x, kid, ct, epk, xpk, kek)) {
        qp_error("X25519 or key derivation failed");
        goto done;
    }
    if (!qp_open(kek, iv, iv + QP_IV_LEN, body_len, out)) {
        OPENSSL_cleanse(out, body_len);
        qp_error("the wrapped key failed authentication (wrong key or tampered value)");
        goto done;
    }
    ok = 1;
done:
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    OPENSSL_cleanse(kek, sizeof(kek));
    EVP_PKEY_CTX_free(kem);
    EVP_PKEY_free(dk);
    EVP_PKEY_free(xsk);
    return ok;
}

int qp_EVP_PKEY_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                        const unsigned char *in, size_t inlen)
{
    unsigned char *secret = NULL;
    size_t secret_len = 0, need;
    int found, ok;

    if (!qp_is_hybrid_wrapped(in, inlen))
        return EVP_PKEY_decrypt(ctx, out, outlen, in, inlen);
    if (outlen == NULL) {
        qp_error("invalid arguments");
        return 0;
    }
    need = inlen - QP_KW_OVERHEAD;
    if (out == NULL) {
        *outlen = need;
        return 1;
    }
    if (*outlen < need) {
        qp_error("output buffer too small for the unwrapped key; size it with a NULL buffer first");
        return 0;
    }
    found = qp_find_key(&qp_kw_secret, "PQ_KEY_WRAP_SECRET", &secret, &secret_len);
    if (found <= 0) {
        qp_error(found < 0 ? "PQ_KEY_WRAP_SECRET is not valid base64" : "Missing PQ_KEY_WRAP_SECRET");
        return 0;
    }
    ok = qp_unwrap(secret, secret_len, EVP_PKEY_CTX_get0_pkey(ctx), out, in, inlen);
    OPENSSL_clear_free(secret, secret_len);
    if (ok)
        *outlen = need;
    return ok;
}

/* ------------------------------------------------------------------------------------------------ */
/* Hybrid signatures                                                                                 */

int qp_is_hybrid_signature(const unsigned char *sig, size_t len)
{
    return sig != NULL && len > QP_SIG_PREFIX_LEN && memcmp(sig, QP_SIG_MAGIC, QP_SIG_MAGIC_LEN) == 0;
}

/* ML-DSA context: "qubit-proof/sign/v1" || kid of the classical key behind ctx. */
static int qp_sign_context(EVP_MD_CTX *ctx, unsigned char out[sizeof(QP_SIGN_CONTEXT) - 1 + QP_KID_LEN])
{
    EVP_PKEY_CTX *pctx = EVP_MD_CTX_get_pkey_ctx(ctx);
    memcpy(out, QP_SIGN_CONTEXT, sizeof(QP_SIGN_CONTEXT) - 1);
    return qp_key_id(pctx != NULL ? EVP_PKEY_CTX_get0_pkey(pctx) : NULL, out + sizeof(QP_SIGN_CONTEXT) - 1);
}

#define QP_SIGN_CONTEXT_LEN (sizeof(QP_SIGN_CONTEXT) - 1 + QP_KID_LEN)

static int qp_mldsa_sign(const unsigned char *seed, const unsigned char *context, const unsigned char *tbs,
                         size_t tbslen, unsigned char out[QP_DSA_SIG_LEN])
{
    int ok = 0;
    size_t len = QP_DSA_SIG_LEN;
    OSSL_PARAM params[2];
    EVP_PKEY *key = qp_keygen_from_seed("ML-DSA-65", seed, QP_DSA_SEED_LEN);
    EVP_PKEY_CTX *ctx = key != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  (void *)context, QP_SIGN_CONTEXT_LEN);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx != NULL && alg != NULL && EVP_PKEY_sign_message_init(ctx, alg, params) == 1
        && EVP_PKEY_sign(ctx, out, &len, tbs != NULL ? tbs : (const unsigned char *)"", tbslen) == 1
        && len == QP_DSA_SIG_LEN)
        ok = 1;
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

static int qp_mldsa_verify(const unsigned char *pub, size_t pub_len, const unsigned char *context,
                           const unsigned char *tbs, size_t tbslen, const unsigned char *sig, size_t sig_len)
{
    int ok = 0;
    OSSL_PARAM params[2];
    EVP_PKEY *key = pub_len == QP_DSA_PUBLIC_LEN ? qp_public_from_bytes("ML-DSA-65", pub, pub_len) : NULL;
    EVP_PKEY_CTX *ctx = key != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  (void *)context, QP_SIGN_CONTEXT_LEN);
    params[1] = OSSL_PARAM_construct_end();
    if (key == NULL)
        qp_error("PQ_SIGN_PUBLIC must be a 1952-byte ML-DSA-65 public key");
    else if (ctx != NULL && alg != NULL && EVP_PKEY_verify_message_init(ctx, alg, params) == 1
             && EVP_PKEY_verify(ctx, sig, sig_len, tbs != NULL ? tbs : (const unsigned char *)"", tbslen) == 1)
        ok = 1;
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

static int qp_sign(const unsigned char *seed, size_t seed_len, EVP_MD_CTX *ctx, unsigned char *sigret,
                   size_t *siglen, const unsigned char *tbs, size_t tbslen)
{
    size_t classical_max = 0, classical_len, need;
    unsigned char pq[QP_DSA_SIG_LEN], context[QP_SIGN_CONTEXT_LEN];

    if (siglen == NULL) {
        qp_error("invalid arguments");
        return 0;
    }
    if (seed_len != QP_DSA_SEED_LEN) {
        qp_error("PQ_SIGN_SECRET must be a 32-byte ML-DSA-65 seed");
        return 0;
    }
    /* A size query with a NULL buffer does not consume the context (EVP_DigestSign(3)). */
    if (EVP_DigestSign(ctx, NULL, &classical_max, tbs, tbslen) != 1)
        return 0;
    if (classical_max > 0xffff) {
        qp_error("classical signature too long for the hybrid format");
        return 0;
    }
    need = QP_SIG_PREFIX_LEN + classical_max + QP_DSA_SIG_LEN;
    if (sigret == NULL) {
        *siglen = need;
        return 1;
    }
    if (*siglen < need) {
        qp_error("signature buffer too small for a hybrid signature; size it with a NULL buffer first");
        return 0;
    }
    if (!qp_sign_context(ctx, context))
        return 0;
    if (!qp_mldsa_sign(seed, context, tbs, tbslen, pq)) {
        qp_error("ML-DSA-65 signing failed");
        return 0;
    }
    classical_len = classical_max;
    if (EVP_DigestSign(ctx, sigret + QP_SIG_PREFIX_LEN, &classical_len, tbs, tbslen) != 1)
        return 0;
    memcpy(sigret, QP_SIG_MAGIC, QP_SIG_MAGIC_LEN);
    sigret[QP_SIG_MAGIC_LEN] = (unsigned char)(classical_len >> 8);
    sigret[QP_SIG_MAGIC_LEN + 1] = (unsigned char)(classical_len & 0xff);
    memcpy(sigret + QP_SIG_PREFIX_LEN + classical_len, pq, QP_DSA_SIG_LEN);
    *siglen = QP_SIG_PREFIX_LEN + classical_len + QP_DSA_SIG_LEN;
    return 1;
}

int qp_EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen,
                      const unsigned char *tbs, size_t tbslen)
{
    unsigned char *seed = NULL;
    size_t seed_len = 0;
    int found, ok;

    if (qp_env_is("PQ_SIGN_MODE", "classical"))
        return EVP_DigestSign(ctx, sigret, siglen, tbs, tbslen);
    found = qp_find_key(&qp_sign_secret, "PQ_SIGN_SECRET", &seed, &seed_len);
    if (found < 0) {
        qp_error("PQ_SIGN_SECRET is not valid base64");
        return 0;
    }
    if (found == 0) {
        if (qp_env_is("PQ_SIGN_MODE", "hybrid")) {
            qp_error("PQ_SIGN_MODE=hybrid but PQ_SIGN_SECRET is not set");
            return 0;
        }
        CRYPTO_THREAD_run_once(&qp_warn_sign_once, qp_warn_sign);
        return EVP_DigestSign(ctx, sigret, siglen, tbs, tbslen);
    }
    ok = qp_sign(seed, seed_len, ctx, sigret, siglen, tbs, tbslen);
    OPENSSL_clear_free(seed, seed_len);
    return ok;
}

int qp_EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen,
                        const unsigned char *tbs, size_t tbslen)
{
    unsigned char *pub = NULL, context[QP_SIGN_CONTEXT_LEN];
    size_t pub_len = 0, classical_len;
    int found, r;

    if (!qp_is_hybrid_signature(sig, siglen)) {
        if (qp_env_is("PQ_SIGN_ACCEPT_LEGACY", "false"))
            return 0;
        return EVP_DigestVerify(ctx, sig, siglen, tbs, tbslen);
    }
    classical_len = ((size_t)sig[QP_SIG_MAGIC_LEN] << 8) | sig[QP_SIG_MAGIC_LEN + 1];
    if (classical_len > siglen - QP_SIG_PREFIX_LEN)
        return 0;
    r = EVP_DigestVerify(ctx, sig + QP_SIG_PREFIX_LEN, classical_len, tbs, tbslen);
    if (r != 1)
        return r;
    found = qp_find_key(&qp_sign_public, "PQ_SIGN_PUBLIC", &pub, &pub_len);
    if (found < 0) {
        qp_error("PQ_SIGN_PUBLIC is not valid base64");
        return -1;
    }
    if (found == 0) {
        /* Without the ML-DSA key only the classical part can be checked: the same assurance as
           accepting legacy signatures, so it is allowed only while that is. */
        if (qp_env_is("PQ_SIGN_ACCEPT_LEGACY", "false"))
            return 0;
        CRYPTO_THREAD_run_once(&qp_warn_verify_once, qp_warn_verify);
        return 1;
    }
    r = qp_sign_context(ctx, context)
        && qp_mldsa_verify(pub, pub_len, context, tbs, tbslen, sig + QP_SIG_PREFIX_LEN + classical_len,
                           siglen - QP_SIG_PREFIX_LEN - classical_len);
    OPENSSL_clear_free(pub, pub_len);
    return r;
}

/* ------------------------------------------------------------------------------------------------ */
/* Key tooling                                                                                       */

int qp_key_wrap_public_from_secret(const unsigned char *secret, size_t secret_len,
                                   unsigned char *public_out, size_t public_len)
{
    int ok = 0;
    EVP_PKEY *dk = NULL, *xsk = NULL;

    if (secret_len != QP_KW_SECRET_LEN || public_len != QP_KW_PUBLIC_LEN)
        return 0;
    dk = qp_keygen_from_seed("ML-KEM-768", secret, QP_KEM_SEED_LEN);
    xsk = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, secret + QP_KEM_SEED_LEN, QP_X_LEN);
    if (dk != NULL && xsk != NULL && qp_get_public(dk, public_out, QP_EK_LEN)
        && qp_x25519_public(xsk, public_out + QP_EK_LEN))
        ok = 1;
    EVP_PKEY_free(dk);
    EVP_PKEY_free(xsk);
    return ok;
}

int qp_sign_public_from_secret(const unsigned char *seed, size_t seed_len,
                               unsigned char *public_out, size_t public_len)
{
    int ok;
    EVP_PKEY *key;

    if (seed_len != QP_DSA_SEED_LEN || public_len != QP_DSA_PUBLIC_LEN)
        return 0;
    key = qp_keygen_from_seed("ML-DSA-65", seed, QP_DSA_SEED_LEN);
    ok = key != NULL && qp_get_public(key, public_out, QP_DSA_PUBLIC_LEN);
    EVP_PKEY_free(key);
    return ok;
}

static int qp_generate(size_t secret_len, size_t public_len,
                       int (*derive)(const unsigned char *, size_t, unsigned char *, size_t),
                       char **public_b64, char **secret_b64)
{
    int ok = 0;
    unsigned char secret[QP_KW_SECRET_LEN], *pub = OPENSSL_malloc(public_len);

    *public_b64 = NULL;
    *secret_b64 = NULL;
    if (pub != NULL && RAND_bytes(secret, (int)secret_len) == 1 && derive(secret, secret_len, pub, public_len)) {
        *public_b64 = qp_b64_encode(pub, public_len);
        *secret_b64 = qp_b64_encode(secret, secret_len);
        ok = *public_b64 != NULL && *secret_b64 != NULL;
    }
    if (!ok) {
        OPENSSL_free(*public_b64);
        OPENSSL_free(*secret_b64);
        *public_b64 = NULL;
        *secret_b64 = NULL;
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_free(pub);
    return ok;
}

int qp_key_wrap_generate(char **public_b64, char **secret_b64)
{
    return qp_generate(QP_KW_SECRET_LEN, QP_KW_PUBLIC_LEN, qp_key_wrap_public_from_secret, public_b64, secret_b64);
}

int qp_sign_generate(char **public_b64, char **secret_b64)
{
    return qp_generate(QP_DSA_SEED_LEN, QP_DSA_PUBLIC_LEN, qp_sign_public_from_secret, public_b64, secret_b64);
}

int qp_key_wrap_set_keys(const unsigned char *public_key, size_t public_len,
                         const unsigned char *secret_key, size_t secret_len)
{
    return qp_key_set(&qp_kw_public, public_key, public_len) && qp_key_set(&qp_kw_secret, secret_key, secret_len);
}

int qp_sign_set_keys(const unsigned char *public_key, size_t public_len,
                     const unsigned char *secret_seed, size_t secret_len)
{
    return qp_key_set(&qp_sign_public, public_key, public_len) && qp_key_set(&qp_sign_secret, secret_seed, secret_len);
}
