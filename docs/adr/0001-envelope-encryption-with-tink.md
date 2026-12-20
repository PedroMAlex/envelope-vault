# ADR-0001: Envelope encryption with Google Tink

- Status: accepted
- Date: 2026-12

## Context

The vault must store secrets so that a database leak exposes nothing readable,
and so that changing the master key does not require re-encrypting every secret.
Implementing cryptography by hand is the most common source of security bugs.

## Decision

1. **Envelope encryption**:
   - Each secret gets its own **data key (DEK)**: a Tink AEAD keyset, `AES256_GCM`.
   - The secret value is encrypted with its DEK.
   - The DEK is serialized and encrypted (**wrapped**) with the **master key (KEK)**, also `AES256_GCM`.
   - The database stores: ciphertext, wrapped DEK, and the id of the KEK version used.
2. **Associated data** on both layers = `secretId + ":" + version`, binding every
   ciphertext to its record (threat T2).
3. **Google Tink** is the only cryptography library allowed. No direct use of
   `javax.crypto` primitives, no custom modes, IVs or padding.

## Consequences

- ✅ A database dump contains only ciphertext (threat T1).
- ✅ KEK rotation only re-wraps small DEKs; secret ciphertexts are untouched.
- ✅ Tink chooses safe defaults (nonces, key sizes) and is hard to misuse.
- ⚠️ Every read costs two decryptions. Acceptable at this scale; measured in week 5.
- ⚠️ Adds a dependency whose API must be wrapped behind a domain port, so the
  domain does not depend on Tink directly (see ADR-0003).

## Alternatives considered

- **Encrypt every secret directly with the master key** — rejected: rotation would
  re-encrypt everything, and one key protects all data with no separation.
- **Database-level encryption (TDE / pgcrypto)** — rejected: the database would
  hold or see the keys, so a database compromise still leaks secrets.
- **Plain JCA (`javax.crypto`)** — rejected: easy to misuse (IV reuse, wrong modes).
