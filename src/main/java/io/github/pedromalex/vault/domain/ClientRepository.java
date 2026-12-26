package io.github.pedromalex.vault.domain;

import java.util.List;
import java.util.Optional;

/** Stores clients. Sees only the hash of each key. */
public interface ClientRepository {

    /** @throws ClientNameTakenException if another client has the same name */
    void create(Client client);

    /**
     * Creates the first administrator and marks the bootstrap as done, atomically, so that it can
     * happen only once even under concurrent requests.
     *
     * @throws BootstrapRefusedException if the bootstrap was already done
     */
    void createFirstAdmin(Client admin);

    /** The client that owns this key, unless the key was revoked. */
    Optional<Client> findActiveByKeyHash(ApiKeyHash keyHash);

    /** The client with this id, unless its key was revoked. */
    Optional<Client> findActiveById(ClientId id);

    /**
     * Revokes the client's key, so it no longer authenticates. Revoking an already revoked key changes nothing.
     *
     * @return false if no client has this id
     */
    boolean revoke(ClientId id);

    /** Every client, revoked ones included, with its policies, sorted by name. */
    List<ClientSummary> findAll();
}
