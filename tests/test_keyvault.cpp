// keyvault tests: data keys round-trip, receipts verify, TLS connects. Run with `make test`.
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cstdio>
#include <cstring>
#include <exception>
#include <string>
#include <vector>

#include "keyvault.h"

static int failures = 0;

static void expect(bool ok, const char *what)
{
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) {
        ERR_print_errors_fp(stderr);
        failures++;
    }
    ERR_clear_error();
}

static X509 *self_signed(EVP_PKEY *key)
{
    X509 *cert = X509_new();
    X509_NAME *name = X509_get_subject_name(cert);
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_set_pubkey(cert, key);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("keyvault.test"), -1, -1, 0);
    X509_set_issuer_name(cert, name);
    X509_sign(cert, key, EVP_sha256());
    return cert;
}

// In-memory handshake between the vault's client and server contexts.
static bool handshake(SSL_CTX *client, SSL_CTX *server, std::string &version, std::string &group)
{
    SSL *c = SSL_new(client), *s = SSL_new(server);
    BIO *bc = nullptr, *bs = nullptr;
    BIO_new_bio_pair(&bc, 0, &bs, 0);
    SSL_set_bio(c, bc, bc);
    SSL_set_bio(s, bs, bs);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    bool done_c = false, done_s = false;
    for (int i = 0; i < 50 && !(done_c && done_s); i++) {
        int rc = done_c ? 1 : SSL_do_handshake(c), rs = done_s ? 1 : SSL_do_handshake(s);
        done_c = rc == 1;
        done_s = rs == 1;
        int ec = done_c ? 0 : SSL_get_error(c, rc), es = done_s ? 0 : SSL_get_error(s, rs);
        if ((!done_c && ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE) ||
            (!done_s && es != SSL_ERROR_WANT_READ && es != SSL_ERROR_WANT_WRITE))
            break;
    }
    bool ok = done_c && done_s;
    if (ok) {
        version = SSL_get_version(c);
        const char *g = SSL_group_to_name(c, static_cast<int>(SSL_get_negotiated_group(c)));
        group = g != nullptr ? g : "?";
    }
    SSL_free(c);
    SSL_free(s);
    return ok;
}

int main()
{
    EVP_PKEY *rsa = EVP_RSA_gen(2048);
    EVP_PKEY *ec = EVP_EC_gen("P-256");
    unsigned char data_key[32];
    RAND_bytes(data_key, sizeof(data_key));

    // Data keys
    unsigned char *wrapped = nullptr, *opened = nullptr;
    size_t wrapped_len = 0, opened_len = 0;
    bool wrapped_ok = kv_wrap_data_key(rsa, data_key, sizeof(data_key), &wrapped, &wrapped_len) == 1;
    expect(wrapped_ok, "wrap a data key");
    if (wrapped_ok) {
        std::printf("     wrapped data key: %zu bytes\n", wrapped_len);
        expect(kv_unwrap_data_key(rsa, wrapped, wrapped_len, &opened, &opened_len) == 1 && opened_len == sizeof(data_key) &&
                   std::memcmp(opened, data_key, sizeof(data_key)) == 0,
               "unwrap returns the same data key");
        OPENSSL_clear_free(opened, opened_len);
        wrapped[wrapped_len - 1] ^= 1;
        opened = nullptr;
        expect(kv_unwrap_data_key(rsa, wrapped, wrapped_len, &opened, &opened_len) != 1, "a corrupted wrapped key is rejected");
        OPENSSL_free(wrapped);
    }

    // A data key wrapped the old way (RSA-OAEP SHA-256, as stored before any change) still opens.
    {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, rsa, nullptr);
        size_t len = 0;
        EVP_PKEY_encrypt_init(ctx);
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256());
        std::vector<unsigned char> stored(512);
        len = stored.size();
        bool ok = EVP_PKEY_encrypt(ctx, stored.data(), &len, data_key, sizeof(data_key)) == 1;
        EVP_PKEY_CTX_free(ctx);
        opened = nullptr;
        ok = ok && kv_unwrap_data_key(rsa, stored.data(), len, &opened, &opened_len) == 1 && opened_len == sizeof(data_key) &&
             std::memcmp(opened, data_key, sizeof(data_key)) == 0;
        OPENSSL_clear_free(opened, opened_len);
        expect(ok, "a data key stored before the change still opens");
    }

    // Backup appliance export (fixed 512-byte field)
    kv_backup_record rec{};
    expect(kv_legacy_export(rsa, data_key, sizeof(data_key), &rec) == 1 && rec.wrapped_len == 256, "legacy export fits the record");
    expect(kv_legacy_export_evp(rsa, data_key, sizeof(data_key), &rec) == 1 && rec.wrapped_len == 256, "legacy EVP export fits the record");

    // Receipts
    const std::string receipt = R"({"payment":"pay_123","amount":4200,"currency":"EUR"})";
    for (EVP_PKEY *key : {ec, rsa}) {
        const char *alg = key == ec ? "ECDSA" : "RSA";
        std::vector<unsigned char> sig;
        try {
            sig = kv::sign_receipt(key, receipt);
        } catch (const std::exception &e) {
            expect(false, e.what());
            continue;
        }
        std::printf("     %s receipt signature: %zu bytes\n", alg, sig.size());
        expect(kv::verify_receipt(key, receipt, sig), "receipt signature verifies");
        expect(!kv::verify_receipt(key, receipt + " ", sig), "an altered receipt is rejected");
    }

    // TLS
    X509 *cert = self_signed(ec);
    SSL_CTX *server = kv_server_ctx(cert, ec), *client = kv_client_ctx();
    std::string version, group;
    expect(server != nullptr && client != nullptr, "TLS contexts are created");
    expect(handshake(client, server, version, group), "the vault's client connects to its server");
    std::printf("     tls: %s, key exchange %s\n", version.c_str(), group.c_str());
    SSL_CTX_free(server);
    SSL_CTX_free(client);
    X509_free(cert);

    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec);
    std::printf("%s\n", failures ? "FAILED" : "all tests passed");
    return failures ? 1 : 0;
}
