package io.github.pedromalex.vault.application;

import io.github.pedromalex.vault.domain.ClientRepository;
import io.github.pedromalex.vault.domain.ClientSummary;
import java.util.List;

/**
 * Lists every client for an admin: scope, policies and whether its key still works, never the key or its hash (T5).
 * Like the search of the audit trail, it is a read without effect, so it adds no entry to the trail.
 */
public class ListClients {

    private final ClientRepository repository;

    public ListClients(ClientRepository repository) {
        this.repository = repository;
    }

    /** Sorted by name, revoked clients included. */
    public List<ClientSummary> list() {
        return repository.findAll();
    }
}
