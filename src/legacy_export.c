/*
 * Export for the old backup appliance. Its record format has a fixed 512-byte field for the wrapped
 * key, so the output size cannot grow. qubit-proof leaves this file alone on purpose.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "keyvault.h"

int kv_legacy_export(EVP_PKEY *pub, const unsigned char *key, size_t key_len, struct kv_backup_record *rec)
{
    RSA *rsa = (RSA *)EVP_PKEY_get0_RSA(pub);
    int n;
    if (rsa == NULL || RSA_size(rsa) > (int)sizeof(rec->wrapped))
        return 0;
    n = RSA_public_encrypt((int)key_len, key, rec->wrapped, rsa, RSA_PKCS1_OAEP_PADDING);
    if (n < 0)
        return 0;
    rec->wrapped_len = (size_t)n;
    return 1;
}

int kv_legacy_export_evp(EVP_PKEY *pub, const unsigned char *key, size_t key_len, struct kv_backup_record *rec)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
    size_t outlen = sizeof(rec->wrapped);
    int ok = ctx != NULL && EVP_PKEY_encrypt_init(ctx) > 0 &&
             EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
             EVP_PKEY_encrypt(ctx, rec->wrapped, &outlen, key, key_len) > 0;
    if (ok)
        rec->wrapped_len = outlen;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}
