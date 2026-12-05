/* keyvault: stores payment records under per-record data keys and signs receipts. */
#ifndef KEYVAULT_H
#define KEYVAULT_H

#include <stddef.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wraps a data key with the vault's RSA public key. *wrapped is allocated; free it with OPENSSL_free. */
int kv_wrap_data_key(EVP_PKEY *pub, const unsigned char *key, size_t key_len,
                     unsigned char **wrapped, size_t *wrapped_len);

/* Opens a wrapped data key. *key is allocated; free it with OPENSSL_clear_free. */
int kv_unwrap_data_key(EVP_PKEY *priv, const unsigned char *wrapped, size_t wrapped_len,
                       unsigned char **key, size_t *key_len);

/* Record format of the old backup appliance: the wrapped key must fit a fixed field. */
struct kv_backup_record {
    unsigned char wrapped[512];
    size_t wrapped_len;
};

int kv_legacy_export(EVP_PKEY *pub, const unsigned char *key, size_t key_len, struct kv_backup_record *rec);
int kv_legacy_export_evp(EVP_PKEY *pub, const unsigned char *key, size_t key_len, struct kv_backup_record *rec);

/* TLS contexts for the vault's HTTPS listener and its outbound calls. */
SSL_CTX *kv_server_ctx(X509 *cert, EVP_PKEY *key);
SSL_CTX *kv_client_ctx(void);

#ifdef __cplusplus
}

#include <string>
#include <vector>

namespace kv {
/* Receipts are signed with the vault's signing key (ECDSA P-256 or RSA), SHA-256. */
std::vector<unsigned char> sign_receipt(EVP_PKEY *key, const std::string &receipt);
bool verify_receipt(EVP_PKEY *key, const std::string &receipt, const std::vector<unsigned char> &sig);
}
#endif

#endif
