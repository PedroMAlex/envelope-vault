package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;

/**
 * Deletes a secret with every version and wrapped data key. Storing at the same path afterwards
 * creates a new secret, with a new identity, starting at version 1.
 */
public class DeleteSecret {

    private final SecretRepository repository;

    public DeleteSecret(SecretRepository repository) {
        this.repository = repository;
    }

    /** @throws SecretNotFoundException if no secret lives at the path, or it is outside the caller's policies */
    public void delete(ClientPolicies caller, SecretPath path) {
        SecretAccess.requirePermitted(caller, path);
        if (!repository.delete(path)) {
            throw new SecretNotFoundException();
        }
    }
}
