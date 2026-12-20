# AGENTS.md — rules for AI agents working on this repository

You write code; a human reviews and approves every change.
Read `docs/threat-model.md` and every file in `docs/adr/` before your first change.

## Workflow

- Work on a branch and open a **pull request**. Never push to `main`.
- One concern per PR. Prefer PRs under ~400 changed lines.
- PR description must include: **what** changed, **why**, **how it was tested**,
  and **which ADR or threat** (T1–T9) it relates to, if any.
- If a task is ambiguous or conflicts with an ADR, stop and ask in the PR instead of guessing.

## Architecture (ADR-0003)

- `domain` imports nothing outside the JDK. No Spring, JPA or Tink annotations or types.
- `application` depends only on `domain`.
- Adapters never depend on each other.
- Only `adapters.out.crypto` and `adapters.out.keys` may use Tink.
- The ArchUnit tests are the source of truth. If they fail, fix the code, not the test.

## Cryptography (ADR-0001, ADR-0002)

- Use **only Google Tink**. Never call `javax.crypto` primitives directly, never pick
  IVs, nonces, modes or padding by hand.
- Always pass associated data (`secretId:version`) when encrypting or decrypting.
- Never log, print, serialize to JSON or include in exceptions: secret values,
  data keys, the master keyset, or API keys. Use the masking value type.
- Never commit key material. Tests generate fresh keys at runtime.

## Testing

- Every use case has unit tests on the domain/application layer, without Spring.
- Persistence and API changes have integration tests using **Testcontainers** (PostgreSQL).
- Security-relevant behaviour needs a test proving the failure case too
  (e.g. decrypting with wrong associated data must fail; a client outside its
  path prefix must get the same error as "not found").
- CI must be green before asking for review.

## Requires explicit human approval — do not do on your own

- Changing or deleting ArchUnit rules, ADRs or the threat model.
- Adding a new dependency (explain why in the PR and what was considered).
- Changing anything about key storage, key rotation or the audit hash chain.
- Disabling, skipping or weakening any test.

## Style

- Java 21+, latest stable Spring Boot, Gradle or Maven as set up in week 1.
- Small classes, explicit names, no clever one-liners in security code.
- Comments explain *why*, not *what*.

## Branches

- `main` holds releases only. It changes through a release pull request from `develop`, reviewed by a human.
- `develop` is the integration branch and the default branch. Every feature branch starts from
  `develop` and goes back to it through a pull request.
- Branch names: `feat/<slug>`, `fix/<slug>`, `docs/<slug>`, `chore/<slug>`, `test/<slug>`.
- Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`).
- Agents never merge. The human reviewer merges.

## Agent skills

### Issue tracker

Issues live in this repo's GitHub Issues, one milestone per roadmap week. See `docs/agents/issue-tracker.md`.

### Triage labels

Four type labels (`bug`, `enhancement`, `docs`, `security`) plus the triage roles, with `needs-review` for `needs-triage`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
