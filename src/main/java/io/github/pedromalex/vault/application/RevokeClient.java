package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ClientId;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.ClientRepository;

/** Revokes a client's API key: from the next request on, the key authenticates nobody. */
public class RevokeClient {

    private final ClientRepository repository;

    public RevokeClient(ClientRepository repository) {
        this.repository = repository;
    }

    /** @throws ClientNotFoundException if no client has this id */
    public void revoke(ClientId id) {
        if (!repository.revoke(id)) {
            throw new ClientNotFoundException();
        }
    }
}
