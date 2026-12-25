package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.SecretNotFoundException;

/**
 * A refusal (denied or not found) whose audit entry has already been written. The caller sees an ordinary
 * {@link SecretNotFoundException}, so the answer stays the same 404 (T9). As an {@link AuditedRefusal}, it tells
 * the transaction decorators to commit before rethrowing; a bare {@code SecretNotFoundException} rolls back.
 *
 * <p>Only {@link SecretAccess} creates it, right after recording the entry.
 */
public final class RecordedRefusal extends SecretNotFoundException implements AuditedRefusal {

    RecordedRefusal() {
    }
}
