# ADR-0003: Clean Architecture enforced by ArchUnit

- Status: accepted
- Date: 2026-12

## Context

Most of the code will be written by AI agents through pull requests. Agents are fast
but tend to take shortcuts across layers (a controller calling a repository, the
domain importing Spring). Code review alone does not catch every violation.
Architecture rules must be **executable**, so the build fails before review.

## Decision

Packages, under `io.github.pedromalex.vault`:

```
domain/          entities, value objects, domain services, ports (interfaces)
application/     use cases; depends only on domain
adapters/
  in/web/        REST controllers, request/response DTOs
  out/persistence/  JPA entities and repositories
  out/crypto/    Tink implementations of the crypto ports
  out/keys/      MasterKeyProvider implementations
config/          Spring wiring
```

Rules, checked by ArchUnit tests that run in CI:

1. `domain` depends on **nothing** outside the JDK: no Spring, no JPA, no Tink.
2. `application` depends only on `domain`.
3. `adapters` may depend on `application` and `domain`; never the reverse.
4. Adapters do not depend on each other (`in.web` never touches `out.persistence`).
5. No cycles between packages.
6. Only `adapters.out.crypto` and `adapters.out.keys` may import `com.google.crypto.tink`.

## Consequences

- ✅ Violations fail the build, whether written by a person or an agent.
- ✅ The domain stays testable with plain unit tests, no Spring context.
- ✅ Swapping Tink, the database or the key source touches one adapter only.
- ⚠️ More mapping code between layers (DTO ↔ domain ↔ JPA entity). Accepted.
- ⚠️ ArchUnit rules themselves can be weakened by an agent. Rule: changes to
  architecture tests require explicit human approval (see `AGENTS.md`).

## Alternatives considered

- **Layered by technical type only (controller/service/repository)** — rejected:
  lets the domain leak into persistence and framework code.
- **Java modules (JPMS) or separate Maven modules** — stronger isolation but heavier
  setup; may be revisited if the project grows.
