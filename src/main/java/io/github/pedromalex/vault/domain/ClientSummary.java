package io.github.pedromalex.vault.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * A client as an admin sees it in a listing: what it may do and whether its key still works. Unlike {@link Client}
 * it has no key hash, so no listing can leak one, by construction (threat T5).
 *
 * @param revokedAt when its key was revoked; empty while the key authenticates
 */
public record ClientSummary(ClientId id, ClientName name, ClientScope scope, ClientPolicies policies,
        Optional<Instant> revokedAt, Instant createdAt) {

    public ClientSummary {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(policies, "policies");
        Objects.requireNonNull(revokedAt, "revokedAt");
        Objects.requireNonNull(createdAt, "createdAt");
    }

    public boolean revoked() {
        return revokedAt.isPresent();
    }
}
