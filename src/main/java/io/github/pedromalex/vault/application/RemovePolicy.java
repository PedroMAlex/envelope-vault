package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.PathPolicy;
import io.github.pedromalex.vault.domain.PolicyNotFoundException;
import io.github.pedromalex.vault.domain.PolicyRepository;

/** Takes a policy away from a client, from its next request on (T4). */
public class RemovePolicy {

    private final PolicyRepository repository;

    public RemovePolicy(PolicyRepository repository) {
        this.repository = repository;
    }

    /** @throws PolicyNotFoundException if the client does not have the policy, or does not exist */
    public void remove(ClientId client, PathPolicy policy) {
        if (!repository.remove(client, policy)) {
            throw new PolicyNotFoundException();
        }
    }
}
