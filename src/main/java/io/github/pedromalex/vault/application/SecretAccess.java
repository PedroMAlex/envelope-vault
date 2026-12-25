package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.SecretPath;

/**
 * The policy check every secret use case runs first, before it touches the repository (T4, T9). A
 * forbidden path fails with the same exception as a missing secret, and since it never reaches the
 * database, neither the answer nor its timing tells whether a secret lives there.
 */
final class SecretAccess {

    private SecretAccess() {
    }

    static void requirePermitted(ClientPolicies caller, SecretPath path) {
        if (!caller.permits(path)) {
            throw new SecretNotFoundException();
        }
    }
}
