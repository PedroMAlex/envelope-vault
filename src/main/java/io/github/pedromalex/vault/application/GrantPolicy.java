package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyRepository;

/** Lets a client use the secrets under a prefix, from its next request on (T4). */
public class GrantPolicy {

    private final PolicyRepository repository;

    public GrantPolicy(PolicyRepository repository) {
        this.repository = repository;
    }

    /** Granting a policy the client already has changes nothing. @throws ClientNotFoundException */
    public void grant(ClientId client, PathPolicy policy) {
        repository.grant(client, policy);
    }
}
