package io.github.pedromalex.vault.domain;

import java.util.Objects;
import java.util.Optional;

/**
 * One audited operation, before it takes its place in the chain. Never holds a secret value.
 *
 * @param path    the secret path, or the prefix of a listing; absent for a listing of everything
 * @param version the version read or written; absent when no single version is involved
 */
public record AuditEvent(ClientId client, AuditOperation operation, Optional<SecretPath> path,
        Optional<Integer> version, AuditOutcome outcome) {

    public AuditEvent {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(operation, "operation");
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(outcome, "outcome");
    }

    /** With {@code null} for an absent path or version. */
    public static AuditEvent of(ClientId client, AuditOperation operation, SecretPath path, Integer version,
            AuditOutcome outcome) {
        return new AuditEvent(client, operation, Optional.ofNullable(path), Optional.ofNullable(version), outcome);
    }
}
