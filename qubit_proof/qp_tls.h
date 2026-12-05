/*
 * TLS settings for post-quantum key exchange, added by qubit-proof. Header only: no build change needed.
 *
 * Drop-in replacements with the same arguments and return values:
 *
 *   SSL_CTX_set_min_proto_version -> qp_SSL_CTX_set_min_proto_version   minimum becomes TLS 1.3
 *   SSL_set_min_proto_version     -> qp_SSL_set_min_proto_version
 *   SSL_CTX_set1_groups_list      -> qp_SSL_CTX_set1_groups_list        X25519MLKEM768 goes first
 *   SSL_set1_groups_list          -> qp_SSL_set1_groups_list
 *   (SSL_CTX_set1_curves_list and SSL_set1_curves_list are the same OpenSSL calls under older names.)
 *
 * Hybrid post-quantum key exchange (X25519MLKEM768) only exists in TLS 1.3. OpenSSL 3.5 and later offer
 * it by default; a group list set by the application replaces that default, so the group helpers put
 * X25519MLKEM768 in front of the list when the linked OpenSSL supports it, and leave the list unchanged
 * when it doesn't.
 *
 * Configuration (environment variables, read on every call):
 *   TLS_MIN_VERSION=TLSv1.2   rollback: allow TLS 1.2 again (also accepts TLSv1, TLSv1.1, TLSv1.3)
 *   TLS_PQ_GROUPS=off         rollback: use the application's group list unchanged
 *
 * Needs OpenSSL 1.1.0 or later; X25519MLKEM768 needs OpenSSL 3.5 or later. Works from C and C++ (the
 * functions are static inline, so there is no linkage to declare).
 */
#ifndef QUBIT_PROOF_QP_TLS_H
#define QUBIT_PROOF_QP_TLS_H

#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

/* The minimum TLS version to use: TLS 1.3 unless TLS_MIN_VERSION names another one. */
static inline int qp_tls_min_version(void)
{
    const char *v = getenv("TLS_MIN_VERSION");
    if (v != NULL && strcmp(v, "TLSv1.2") == 0)
        return TLS1_2_VERSION;
    if (v != NULL && strcmp(v, "TLSv1.1") == 0)
        return TLS1_1_VERSION;
    if (v != NULL && strcmp(v, "TLSv1") == 0)
        return TLS1_VERSION;
    return TLS1_3_VERSION;
}

/* The version argument is the old minimum; it is replaced by qp_tls_min_version(). */
static inline int qp_SSL_CTX_set_min_proto_version(SSL_CTX *ctx, int version)
{
    (void)version;
    return (int)SSL_CTX_set_min_proto_version(ctx, qp_tls_min_version());
}

static inline int qp_SSL_set_min_proto_version(SSL *ssl, int version)
{
    (void)version;
    return (int)SSL_set_min_proto_version(ssl, qp_tls_min_version());
}

/* The group list with X25519MLKEM768 in front, or NULL when it should be used unchanged. */
static inline char *qp_tls_hybrid_groups(const char *groups)
{
    const char *off = getenv("TLS_PQ_GROUPS");
    const char *hybrid;
    char *out;
    size_t len, hlen;

    if (groups == NULL || (off != NULL && strcmp(off, "off") == 0))
        return NULL;
    /* Already hybrid, or OpenSSL's own default list (which includes X25519MLKEM768 on 3.5+). */
    if (strstr(groups, "MLKEM") != NULL || strstr(groups, "mlkem") != NULL || strstr(groups, "DEFAULT") != NULL)
        return NULL;
    /* With explicit "*" key shares, X25519MLKEM768 becomes one too, so clients send it first. */
    hybrid = strchr(groups, '*') != NULL ? "*X25519MLKEM768:" : "X25519MLKEM768:";
    hlen = strlen(hybrid);
    len = strlen(groups);
    out = (char *)malloc(hlen + len + 1);
    if (out == NULL)
        return NULL;
    memcpy(out, hybrid, hlen);
    memcpy(out + hlen, groups, len + 1);
    return out;
}

static inline int qp_SSL_CTX_set1_groups_list(SSL_CTX *ctx, const char *groups)
{
    char *hybrid = qp_tls_hybrid_groups(groups);
    int ok = 0;
    if (hybrid != NULL) {
        /* Fails, leaving the context unchanged, when this OpenSSL has no X25519MLKEM768. */
        ERR_set_mark();
        ok = (int)SSL_CTX_set1_groups_list(ctx, hybrid);
        free(hybrid);
        if (ok == 1) {
            ERR_clear_last_mark();
            return ok;
        }
        ERR_pop_to_mark();
    }
    return (int)SSL_CTX_set1_groups_list(ctx, groups);
}

static inline int qp_SSL_set1_groups_list(SSL *ssl, const char *groups)
{
    char *hybrid = qp_tls_hybrid_groups(groups);
    int ok = 0;
    if (hybrid != NULL) {
        ERR_set_mark();
        ok = (int)SSL_set1_groups_list(ssl, hybrid);
        free(hybrid);
        if (ok == 1) {
            ERR_clear_last_mark();
            return ok;
        }
        ERR_pop_to_mark();
    }
    return (int)SSL_set1_groups_list(ssl, groups);
}

#endif /* QUBIT_PROOF_QP_TLS_H */
