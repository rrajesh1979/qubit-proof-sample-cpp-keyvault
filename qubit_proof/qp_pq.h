/*
 * Hybrid post-quantum key wrapping and signatures, added by qubit-proof.
 *
 * Drop-in replacements for four OpenSSL EVP calls, with the same arguments and return values:
 *
 *   EVP_PKEY_encrypt  -> qp_EVP_PKEY_encrypt   new values use ML-KEM-768 + X25519 + AES-256-GCM
 *   EVP_PKEY_decrypt  -> qp_EVP_PKEY_decrypt   opens hybrid values and values wrapped with RSA earlier
 *   EVP_DigestSign    -> qp_EVP_DigestSign     adds an ML-DSA-65 signature next to the current one
 *   EVP_DigestVerify  -> qp_EVP_DigestVerify   checks both; accepts old signatures during rollout
 *
 * The output is in the qubit-proof wire format v1 shared by every language, bound to the classical key
 * in the context (SHA-256 of its public key): a value wrapped for one RSA key does not open with another,
 * and an ML-DSA signature made next to one classical key does not verify next to another. Hybrid outputs are larger
 * than RSA or ECDSA outputs, so these functions keep the EVP size-query contract: call once with a NULL
 * output buffer to learn the size, allocate that much, then call again. A buffer smaller than *outlen
 * needs is refused without being written to.
 *
 * Merging this changes nothing until keys are configured: without PQ keys every call goes straight to
 * the original OpenSSL function (with a one-time warning on stderr).
 *
 * Configuration (environment variables, read on every call):
 *   PQ_KEY_WRAP_PUBLIC   base64 ML-KEM-768 + X25519 public key, 1216 bytes (writers)
 *   PQ_KEY_WRAP_SECRET   base64 ML-KEM-768 seed + X25519 private key, 96 bytes (readers)
 *   KEY_WRAP_MODE=hybrid require the hybrid path; fail instead of falling back to RSA
 *   KEY_WRAP_MODE=rsa    rollback: new values are wrapped with RSA again, no redeploy needed
 *   PQ_SIGN_SECRET       base64 ML-DSA-65 seed, 32 bytes (signers)
 *   PQ_SIGN_PUBLIC       base64 ML-DSA-65 public key, 1952 bytes (verifiers)
 *   PQ_SIGN_MODE=hybrid  require the hybrid path; fail instead of signing the old way
 *   PQ_SIGN_MODE=classical       rollback: sign the old way only
 *   PQ_SIGN_ACCEPT_LEGACY=false  end of rollout: reject signatures without ML-DSA
 *
 * Needs OpenSSL 3.5 or later (ML-KEM and ML-DSA). Errors go on the OpenSSL error queue.
 */
#ifndef QUBIT_PROOF_QP_PQ_H
#define QUBIT_PROOF_QP_PQ_H

#include <stddef.h>
#include <openssl/evp.h>

/*
 * qp_EVP_PKEY_encrypt    same contract as EVP_PKEY_encrypt. ctx is the RSA context, used for rollback and
 *                        until PQ keys are set; its key is also the classical key the hybrid value is bound to.
 * qp_EVP_PKEY_decrypt    same contract as EVP_PKEY_decrypt. Hybrid values need PQ_KEY_WRAP_SECRET; others go to ctx.
 * qp_EVP_DigestSign      same contract as EVP_DigestSign. ctx makes the classical part, exactly as before.
 * qp_EVP_DigestVerify    same contract as EVP_DigestVerify: 1 if valid, 0 if not, negative on error.
 * qp_is_hybrid_wrapped / qp_is_hybrid_signature   1 if the value is in the hybrid wire format, else 0.
 *
 * Key tooling (keys use the encodings in docs/wire-format.md; return 1 on success):
 * qp_key_wrap_generate / qp_sign_generate   new key pair as NUL-terminated base64 strings allocated with
 *                        OPENSSL_malloc; free them with OPENSSL_free.
 * qp_key_wrap_public_from_secret / qp_sign_public_from_secret   derive the public key from the secret.
 * qp_key_wrap_set_keys / qp_sign_set_keys   for tests and rotation tooling: keys used instead of the
 *                        environment variables. NULL clears. The bytes are copied. Not thread-safe; call
 *                        before other threads use the helper.
 *
 * The declarations are written out once for C and once for C++ (extern "C") instead of a split
 * extern "C" { } block, so tools that don't evaluate #ifdef read the file cleanly. Certification checks
 * that both lists are identical.
 */
#ifdef __cplusplus
extern "C" {
int qp_EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen);
int qp_EVP_PKEY_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen);
int qp_EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen, const unsigned char *tbs, size_t tbslen);
int qp_EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen, const unsigned char *tbs, size_t tbslen);
int qp_is_hybrid_wrapped(const unsigned char *value, size_t len);
int qp_is_hybrid_signature(const unsigned char *sig, size_t len);
int qp_key_wrap_generate(char **public_b64, char **secret_b64);
int qp_key_wrap_public_from_secret(const unsigned char *secret, size_t secret_len, unsigned char *public_out, size_t public_len);
int qp_sign_generate(char **public_b64, char **secret_b64);
int qp_sign_public_from_secret(const unsigned char *seed, size_t seed_len, unsigned char *public_out, size_t public_len);
int qp_key_wrap_set_keys(const unsigned char *public_key, size_t public_len, const unsigned char *secret_key, size_t secret_len);
int qp_sign_set_keys(const unsigned char *public_key, size_t public_len, const unsigned char *secret_seed, size_t secret_len);
}
#else
int qp_EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen);
int qp_EVP_PKEY_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen);
int qp_EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen, const unsigned char *tbs, size_t tbslen);
int qp_EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen, const unsigned char *tbs, size_t tbslen);
int qp_is_hybrid_wrapped(const unsigned char *value, size_t len);
int qp_is_hybrid_signature(const unsigned char *sig, size_t len);
int qp_key_wrap_generate(char **public_b64, char **secret_b64);
int qp_key_wrap_public_from_secret(const unsigned char *secret, size_t secret_len, unsigned char *public_out, size_t public_len);
int qp_sign_generate(char **public_b64, char **secret_b64);
int qp_sign_public_from_secret(const unsigned char *seed, size_t seed_len, unsigned char *public_out, size_t public_len);
int qp_key_wrap_set_keys(const unsigned char *public_key, size_t public_len, const unsigned char *secret_key, size_t secret_len);
int qp_sign_set_keys(const unsigned char *public_key, size_t public_len, const unsigned char *secret_seed, size_t secret_len);
#endif

#endif /* QUBIT_PROOF_QP_PQ_H */
