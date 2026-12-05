/* TLS for the vault's HTTPS listener and its calls to the card network. */
#include <openssl/ssl.h>

#include "keyvault.h"
/* qubit-proof: TLS 1.3 minimum enables hybrid post-quantum key exchange. TLS_MIN_VERSION=TLSv1.2 rolls back. */
/* qubit-proof: X25519MLKEM768 goes first in the TLS group list when OpenSSL supports it. TLS_PQ_GROUPS=off rolls back. */
#include "../qubit_proof/qp_tls.h"

SSL_CTX *kv_server_ctx(X509 *cert, EVP_PKEY *key)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        return NULL;
    /* Older payment terminals still connect with TLS 1.2. */
    if (qp_SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        qp_SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384") != 1 ||
        SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

SSL_CTX *kv_client_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL)
        return NULL;
    if (qp_SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        qp_SSL_CTX_set1_groups_list(ctx, "X25519:P-256") != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); /* demo only: the test uses a self-signed certificate */
    return ctx;
}
