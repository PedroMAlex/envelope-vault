package io.github.pedromalex.vault.domain;

import java.util.Set;

/**
 * Every policy granted to one client. Deny by default: a path is permitted only if some policy covers it,
 * so a client without policies is permitted nothing (threat T4). Deciding needs the path alone, never the
 * stored secrets, which is what lets a forbidden path be refused before the database is asked (threat T9).
 */
public record ClientPolicies(Set<PathPolicy> policies) {

    public ClientPolicies {
        policies = Set.copyOf(policies);
    }

    public static ClientPolicies none() {
        return new ClientPolicies(Set.of());
    }

    public boolean permits(SecretPath path) {
        return policies.stream().anyMatch(policy -> policy.covers(path));
    }
}
