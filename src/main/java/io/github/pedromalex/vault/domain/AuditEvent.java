package io.github.pedromalex.vault.domain;

import java.util.Objects;
import java.util.Optional;

/**
 * One audited operation, before it takes its place in the chain. Never holds a secret value or an API key.
 *
 * @param client    the client that acted
 * @param path      the secret path, or the prefix of a listing; absent for admin operations and for a listing
 *                  of everything
 * @param version   the version read or written; absent when no single version is involved
 * @param subject   the client an admin operation acted on; absent for secret operations
 * @param policy    the path policy granted or removed; absent otherwise
 */
public record AuditEvent(ClientId client, AuditOperation operation, Optional<SecretPath> path,
        Optional<Integer> version, Optional<ClientId> subject, Optional<PathPolicy> policy, AuditOutcome outcome) {

    public AuditEvent {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(operation, "operation");
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(outcome, "outcome");
    }

    /** A secret operation, with {@code null} for an absent path or version. */
    public static AuditEvent of(ClientId client, AuditOperation operation, SecretPath path, Integer version,
            AuditOutcome outcome) {
        return new AuditEvent(client, operation, Optional.ofNullable(path), Optional.ofNullable(version),
                Optional.empty(), Optional.empty(), outcome);
    }

    /** An admin operation on another client, with {@code null} for an absent policy. */
    public static AuditEvent admin(ClientId admin, AuditOperation operation, ClientId subject, PathPolicy policy,
            AuditOutcome outcome) {
        return new AuditEvent(admin, operation, Optional.empty(), Optional.empty(),
                Optional.of(Objects.requireNonNull(subject, "subject")), Optional.ofNullable(policy), outcome);
    }

    /**
     * A secret path the response to a leaked master key affected, recorded on behalf of the admin who started it.
     * The path tells its owner to change the value at the source; the value itself never enters the trail.
     */
    public static AuditEvent incidentAffectedPath(ClientId admin, SecretPath path) {
        return new AuditEvent(admin, AuditOperation.INCIDENT_AFFECTED_PATH, Optional.of(path), Optional.empty(),
                Optional.empty(), Optional.empty(), AuditOutcome.ALLOWED);
    }

    /** An admin operation on the master key, such as starting a rotation. */
    public static AuditEvent masterKey(ClientId admin, AuditOperation operation) {
        return new AuditEvent(admin, operation, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), AuditOutcome.ALLOWED);
    }

    /** An admin opening a console session (ADR-0005, decision 6). */
    public static AuditEvent sessionOpened(ClientId admin) {
        return session(admin, AuditOperation.OPEN_SESSION, AuditOutcome.ALLOWED);
    }

    /** An admin closing its console session. A session that times out is nobody's action and records nothing. */
    public static AuditEvent sessionClosed(ClientId admin) {
        return session(admin, AuditOperation.CLOSE_SESSION, AuditOutcome.ALLOWED);
    }

    /**
     * A refused console login: an opening that was denied. A key that matched no client names
     * {@link ClientId#UNKNOWN}.
     */
    public static AuditEvent sessionRefused(ClientId client) {
        return session(client, AuditOperation.OPEN_SESSION, AuditOutcome.DENIED);
    }

    private static AuditEvent session(ClientId client, AuditOperation operation, AuditOutcome outcome) {
        return new AuditEvent(client, operation, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), outcome);
    }
}
