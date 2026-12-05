// Payment receipts are signed so merchants can prove what the vault recorded.
#include <openssl/evp.h>

#include <stdexcept>
#include <string>
#include <vector>

#include "keyvault.h"
/* qubit-proof: signatures also carry ML-DSA-65. PQ_SIGN_MODE=classical rolls back. */
#include "../qubit_proof/qp_pq.h"

namespace kv {

std::vector<unsigned char> sign_receipt(EVP_PKEY *key, const std::string &receipt)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (md == nullptr || EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, key) != 1) {
        EVP_MD_CTX_free(md);
        throw std::runtime_error("receipt signing failed");
    }
    const auto *data = reinterpret_cast<const unsigned char *>(receipt.data());
    size_t siglen = 0;
    if (qp_EVP_DigestSign(md, nullptr, &siglen, data, receipt.size()) != 1) {
        EVP_MD_CTX_free(md);
        throw std::runtime_error("receipt signing failed");
    }
    std::vector<unsigned char> sig(siglen);
    if (qp_EVP_DigestSign(md, sig.data(), &siglen, data, receipt.size()) != 1) {
        EVP_MD_CTX_free(md);
        throw std::runtime_error("receipt signing failed");
    }
    EVP_MD_CTX_free(md);
    sig.resize(siglen);
    return sig;
}

bool verify_receipt(EVP_PKEY *key, const std::string &receipt, const std::vector<unsigned char> &sig)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    const auto *data = reinterpret_cast<const unsigned char *>(receipt.data());
    bool ok = md != nullptr && EVP_DigestVerifyInit(md, nullptr, EVP_sha256(), nullptr, key) == 1 &&
              qp_EVP_DigestVerify(md, sig.data(), sig.size(), data, receipt.size()) == 1;
    EVP_MD_CTX_free(md);
    return ok;
}

} // namespace kv
