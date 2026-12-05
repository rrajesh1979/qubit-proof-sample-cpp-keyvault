/* Data keys for stored payment records are wrapped with the vault's RSA key (RSA-OAEP, SHA-256). */
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "keyvault.h"
/* qubit-proof: data keys are wrapped with hybrid ML-KEM-768 + X25519. KEY_WRAP_MODE=rsa rolls back. */
#include "../qubit_proof/qp_pq.h"

static EVP_PKEY_CTX *oaep_ctx(EVP_PKEY *key, int decrypt)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (ctx == NULL)
        return NULL;
    if ((decrypt ? EVP_PKEY_decrypt_init(ctx) : EVP_PKEY_encrypt_init(ctx)) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

int kv_wrap_data_key(EVP_PKEY *pub, const unsigned char *key, size_t key_len,
                     unsigned char **wrapped, size_t *wrapped_len)
{
    EVP_PKEY_CTX *ctx = oaep_ctx(pub, 0);
    unsigned char *out = NULL;
    size_t outlen = 0;
    int ok = 0;

    if (ctx == NULL)
        goto done;
    if (qp_EVP_PKEY_encrypt(ctx, NULL, &outlen, key, key_len) <= 0)
        goto done;
    out = OPENSSL_malloc(outlen);
    if (out == NULL)
        goto done;
    if (qp_EVP_PKEY_encrypt(ctx, out, &outlen, key, key_len) <= 0)
        goto done;
    *wrapped = out;
    *wrapped_len = outlen;
    out = NULL;
    ok = 1;
done:
    OPENSSL_free(out);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int kv_unwrap_data_key(EVP_PKEY *priv, const unsigned char *wrapped, size_t wrapped_len,
                       unsigned char **key, size_t *key_len)
{
    EVP_PKEY_CTX *ctx = oaep_ctx(priv, 1);
    unsigned char *out = NULL;
    size_t outlen = 0;
    int ok = 0;

    if (ctx == NULL)
        goto done;
    if (qp_EVP_PKEY_decrypt(ctx, NULL, &outlen, wrapped, wrapped_len) <= 0)
        goto done;
    out = OPENSSL_malloc(outlen);
    if (out == NULL)
        goto done;
    if (qp_EVP_PKEY_decrypt(ctx, out, &outlen, wrapped, wrapped_len) <= 0)
        goto done;
    *key = out;
    *key_len = outlen;
    out = NULL;
    ok = 1;
done:
    OPENSSL_clear_free(out, outlen);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}
