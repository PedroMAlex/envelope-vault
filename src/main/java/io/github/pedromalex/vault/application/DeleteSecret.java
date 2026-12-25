package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;

/**
 * Deletes a secret with every version and wrapped data key. Storing at the same path afterwards
 * creates a new secret, with a new identity, starting at version 1. Every attempt is recorded in the
 * audit trail (T6).
 */
public class DeleteSecret {

    private final SecretRepository repository;
    private final AuditTrail audit;

    public DeleteSecret(SecretRepository repository, AuditTrail audit) {
        this.repository = repository;
        this.audit = audit;
    }

    /** @throws SecretNotFoundException if no secret lives at the path, or it is outside the caller's policies */
    public void delete(AuthenticatedClient caller, SecretPath path) {
        SecretAccess.requirePermitted(audit, caller, AuditOperation.DELETE, path, null);
        if (!repository.delete(path)) {
            throw SecretAccess.notFound(audit, caller, AuditOperation.DELETE, path, null);
        }
        SecretAccess.allowed(audit, caller, AuditOperation.DELETE, path, null);
    }
}
