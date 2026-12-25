package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditEvent;
import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.AuditOutcome;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;

/**
 * The policy check every secret use case runs first, before it touches the repository (T4, T9). A
 * forbidden path fails with the same exception as a missing secret, and since it never reaches the
 * database, neither the answer nor its timing tells whether a secret lives there.
 *
 * <p>Both refusals are recorded in the audit trail first, each with its real reason (T6). The use case
 * decorators commit the entry even though the exception follows.
 */
final class SecretAccess {

    private SecretAccess() {
    }

    static void requirePermitted(AuditTrail audit, AuthenticatedClient caller, AuditOperation operation,
            SecretPath path, Integer version) {
        if (!caller.policies().permits(path)) {
            audit.record(AuditEvent.of(caller.id(), operation, path, version, AuditOutcome.DENIED));
            throw new SecretNotFoundException();
        }
    }

    /** Records that nothing was at the path and returns the exception for the caller to throw. */
    static SecretNotFoundException notFound(AuditTrail audit, AuthenticatedClient caller, AuditOperation operation,
            SecretPath path, Integer version) {
        audit.record(AuditEvent.of(caller.id(), operation, path, version, AuditOutcome.NOT_FOUND));
        return new SecretNotFoundException();
    }

    static void allowed(AuditTrail audit, AuthenticatedClient caller, AuditOperation operation, SecretPath path,
            Integer version) {
        audit.record(AuditEvent.of(caller.id(), operation, path, version, AuditOutcome.ALLOWED));
    }
}
