package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.AuditOperation;
import io.github.pedromalex.vault.domain.ClientPolicies;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.SecretPath;
import io.github.pedromalex.vault.domain.SecretRepository;
import io.github.pedromalex.vault.domain.SecretSummary;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Lists secrets by path prefix, matched segment by segment, within the caller's policies only (T4). Shows
 * paths and version numbers; no value is decrypted.
 *
 * <p>The repository is asked only about the areas the policies open, narrowed by the requested prefix, so a
 * listing under a forbidden prefix never reaches the database and comes back empty (T9).
 *
 * <p>Every listing is recorded in the audit trail with the requested prefix (T6). It is never denied: what
 * the caller may not see is left out, not refused.
 */
public class ListSecrets {

    private final SecretRepository repository;
    private final AuditTrail audit;

    public ListSecrets(SecretRepository repository, AuditTrail audit) {
        this.repository = repository;
        this.audit = audit;
    }

    public List<SecretSummary> list(AuthenticatedClient caller, Optional<SecretPath> prefix) {
        List<SecretSummary> found = permitted(caller.policies(), prefix);
        SecretAccess.allowed(audit, caller, AuditOperation.LIST, prefix.orElse(null), null);
        return found;
    }

    private List<SecretSummary> permitted(ClientPolicies caller, Optional<SecretPath> prefix) {
        // Keyed by path so overlapping policies list a path once. Merging several areas means sorting here,
        // by code point; paths are ASCII, so that is plain byte order whatever the database collation is.
        Map<String, SecretSummary> permitted = new TreeMap<>();
        for (PathPolicy policy : caller.policies()) {
            Optional<SecretPath> area = intersection(policy, prefix);
            if (area.isEmpty()) {
                continue;
            }
            for (SecretSummary summary : repository.list(area)) {
                // The area includes the policy prefix itself, which the policy does not cover.
                if (caller.permits(summary.path())) {
                    permitted.put(summary.path().value(), summary);
                }
            }
        }
        return List.copyOf(permitted.values());
    }

    /** The narrower of the policy prefix and the requested one, or empty when they do not overlap. */
    private static Optional<SecretPath> intersection(PathPolicy policy, Optional<SecretPath> requested) {
        if (requested.isEmpty() || policy.prefix().isWithin(requested.get())) {
            return Optional.of(policy.prefix());
        }
        if (requested.get().isWithin(policy.prefix())) {
            return requested;
        }
        return Optional.empty();
    }
}
