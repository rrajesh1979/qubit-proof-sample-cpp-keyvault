# cpp-keyvault

Sample C/C++ service used by the qubit-proof demo. It deliberately uses quantum-vulnerable cryptography
through OpenSSL so the demo has something real to fix:

- `src/wrap.c` wraps each payment record's data key with RSA-OAEP (`EVP_PKEY_encrypt`, sized with the
  EVP size query). qubit-proof fixes it.
- `src/receipts.cpp` signs receipts with ECDSA or RSA (`EVP_DigestSign` with a size query, into a
  `std::vector`). qubit-proof fixes it.
- `src/tls.c` allows TLS 1.2 and sets a classical-only group list. qubit-proof fixes both.
- `src/legacy_export.c` writes wrapped keys into a fixed 512-byte record field (`RSA_public_encrypt` into an
  `RSA_size()` buffer, and `EVP_PKEY_encrypt` into the same field). A hybrid value would not fit, so
  qubit-proof **refuses** to rewrite it and leaves it to a person.

Not for production use.

```bash
make test                      # OpenSSL 3 at /opt/homebrew/opt/openssl@3.5, or: make test OPENSSL=/path/to/prefix
```

After the qubit-proof fixes are applied, the build also compiles `qubit_proof/qp_pq.c`, which needs
**OpenSSL 3.5 or later**.
