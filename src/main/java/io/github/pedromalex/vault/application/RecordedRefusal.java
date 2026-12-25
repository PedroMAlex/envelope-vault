package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.SecretNotFoundException;

/**
 * A refusal (denied or not found) whose audit entry has already been written. The caller sees an ordinary
 * {@link SecretNotFoundException}, so the answer stays the same 404 (T9). Only this type tells the transaction
 * decorators to commit before rethrowing: the entry of a refused attempt must stay in the trail (T6), while
 * any other failure, a bare {@code SecretNotFoundException} included, rolls back.
 *
 * <p>Only {@link SecretAccess} creates it, right after recording the entry.
 */
public final class RecordedRefusal extends SecretNotFoundException {

    RecordedRefusal() {
    }
}
