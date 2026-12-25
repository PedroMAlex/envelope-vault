package io.github.pedromalex.vault.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * What an admin looks for in the audit trail. Every present criterion must match; an absent one matches all.
 *
 * @param client an entry matches if this client acted or was acted on
 * @param path   an entry matches if its secret path, or the prefix of its policy, is this path or under it,
 *               segment by segment
 * @param from   inclusive
 * @param to     exclusive
 */
public record AuditFilter(Optional<ClientId> client, Optional<SecretPath> path, Optional<Instant> from,
        Optional<Instant> to) {

    public AuditFilter {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
    }

    public static AuditFilter none() {
        return new AuditFilter(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    }

    public boolean matches(AuditEntry entry) {
        AuditEvent event = entry.event();
        boolean clientMatches = client.isEmpty()
                || event.client().equals(client.get())
                || event.subject().equals(client);
        boolean pathMatches = path.isEmpty()
                || event.path().filter(p -> p.isWithin(path.get())).isPresent()
                || event.policy().filter(p -> p.prefix().isWithin(path.get())).isPresent();
        boolean fromMatches = from.isEmpty() || !entry.occurredAt().isBefore(from.get());
        boolean toMatches = to.isEmpty() || entry.occurredAt().isBefore(to.get());
        return clientMatches && pathMatches && fromMatches && toMatches;
    }
}
