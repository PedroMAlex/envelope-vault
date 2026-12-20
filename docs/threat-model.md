# Threat model

Status: draft v1 — reviewed at the end of each roadmap week.

## 1. What we protect (assets)

| Asset | Why it matters |
|---|---|
| Secret values (passwords, API keys, tokens) | The whole point of the vault. Leaking one compromises another system. |
| Master key (KEK) | Decrypts every data key, therefore every secret. Highest-value asset. |
| Data keys (DEKs) | One per secret. Leaking one plaintext DEK exposes one secret. |
| Client credentials (API keys) | Whoever holds one can act as that client. |
| Audit log | Evidence of who accessed what. Useless if it can be silently edited. |

## 2. Who we protect it from (actors)

- **External attacker** with network access to the API, no credentials.
- **Attacker with a database dump** (backup leak, SQL injection elsewhere, misconfigured snapshot).
- **Legitimate client overreaching** — a client that tries to read secrets outside its permissions.
- **Insider with database access** who tries to read secrets or erase traces from the audit log.

## 3. Trust boundaries

```
[client app] --HTTPS + API key--> [vault API] --SQL--> [PostgreSQL]
                                       |
                                       +--reads at startup--> [master key source]
```

- The database is **not trusted** with plaintext: it only ever stores ciphertext and hashes.
- The master key lives **outside the database**, in a separate source (see ADR-0002).
- The vault process memory is trusted (see out of scope).

## 4. Threats and mitigations

| # | Threat | Mitigation |
|---|---|---|
| T1 | Database dump leaks secrets | Secrets encrypted with per-secret DEKs; DEKs wrapped by the KEK, which is never stored in the database. A dump contains only ciphertext. |
| T2 | Attacker swaps ciphertexts between rows (e.g. moves an encrypted secret to a record they can read) | AEAD with **associated data** = secret id + version. Decryption fails if a ciphertext is moved to another record. |
| T3 | Master key compromised | Versioned KEKs and rotation (ADR-0002): new KEK becomes primary, all DEKs are re-wrapped, old KEK is destroyed. |
| T4 | Client reads secrets it should not | Every request authenticated by API key; policies restrict each client to path prefixes (e.g. `payments/*`). Deny by default. |
| T5 | API keys leak from the database | API keys stored only as SHA-256 hashes (keys are high-entropy random values, so a plain hash is sufficient). Shown in plaintext once, at creation. |
| T6 | Insider edits or deletes audit entries | Append-only audit table with a **hash chain**: each entry stores the hash of the previous one. A verification endpoint detects any break in the chain. |
| T7 | Secrets leak through logs, errors or metrics | Secret values and key material are never logged; a dedicated value type masks itself in `toString()`. Tested. |
| T8 | Homemade crypto bugs | No custom primitives. Only Google Tink (ADR-0001). |
| T9 | Brute force / enumeration on the API | Rate limiting per client; identical error for "not found" and "forbidden". |

## 5. Out of scope (stated explicitly)

- An attacker with root on the host running the vault (can read process memory, including the KEK).
- A malicious operator who has access to the master key source.
- Side-channel attacks (timing, cache) beyond what Tink already handles.
- Hardware security modules (HSM) and cloud KMS — the design leaves a port for them (ADR-0002) but they are not implemented.
- High availability and multi-region replication.

## 6. Open questions

- Should secrets keep old versions after an update? (Leaning yes, with a retention limit.)
- How long is the old KEK kept after a rotation starts? (Until re-wrap completes + a grace period.)
